# Release keys, revocation and boot enrolment

This is a release procedure and a QEMU test fixture, not a production key ceremony. The
fixture uses fresh RSA test keys in `local/tmp/way-releasekeys/` for each run. No private key,
firmware variable, MOK entry or TPM belonging to the host is read or changed. The VM uses
copies of OVMF code and variables under `local/`. `tools/release/release.py` creates the
keys and performs the artifact operations; `tools/release/build-test-image.sh` and
`tests/way-release/run.sh` exercise a signed image and a `dbx` revocation;
`tools/release/audit.py` judges every signature the image ships.

## Trust domains and key custody

| Key | Custody | Use | Rotation and revocation |
|---|---|---|---|
| Offline release root | Kept offline, with separately held recovery material | Certifies the five release subkeys; does not sign artifacts or manifests | Replace through an explicit trust-store transition and recovery image. Compromise requires replacing every descendant and re-establishing the trust root. |
| Manifest approval signer | Separate offline release authority | Signs a reviewed manifest of artifact names and SHA-256 hashes | Issue a new approval certificate under the release root and replace the one each verifier holds. A verifier trusts exactly one approval certificate, so manifests signed by the replaced one stop verifying. No list of retired approval certificates exists. |
| Kernel/UKI signer | Offline signing workstation or tightly controlled signer | Signs the standalone PE kernel and the UKI, including its kernel, initrd, command line and metadata | Enrol next certificate in firmware `db` before publishing its image. Revoke the old certificate through a KEK-authorized `dbx` update, and retire its boot enrolment digest. |
| Module signer | Separate signing workstation | Signs each module from `modules.order`; the public certificate is compiled into the kernel. The kernel build is given that certificate and nothing else, so it cannot sign | Build a kernel with the new public module certificate before changing module signatures. Old signed modules remain valid to an old kernel, so the old kernel's boot path must also be revoked. |
| Model-store signer | Separate signing workstation | Signs the SHA-256 fs-verity digest in a PKCS#7 signature | Provision the public certificate into `.fs-verity` and `.way-store` before sealing. A sealed ring cannot accept a replacement: a new trusted boot must provision it before seal. Revocation does not evict already registered immutable model snapshots. |
| Boot/enrolment signer | Separate signing workstation | Signs shim or a future first-stage loader and authenticates the enrolment distribution channel | Add its replacement to `db` before deploying it, then use `dbx` for the old certificate. Enrolment files must be delivered through a channel authenticated by this key or the release root; a local root filesystem alone is mutable. |

Production PK and KEK are separate offline platform keys. PK authorizes KEK changes; KEK
authorizes authenticated `db`/`dbx` updates. Daily signing jobs receive neither. The
test script uses disposable PK/KEK and writes an OVMF variable-store copy directly;
that direct edit is **only** a test substitute for authenticated firmware updates.
For production, keep old and new certificates enrolled during the update window,
verify recovery media under the new policy, then apply an authenticated `dbx` update
and remove old boot measurements from enrolment. Never remove the only working
recovery path first.

The current image uses the distribution's shim and signed GRUB. A project signature
on shim permits OVMF to launch it, while shim's embedded vendor certificate still
permits vendor-signed second stages. Therefore this image cannot claim that every
allowed boot runs Way governance. To remove that vendor trust, either ship an own
shim or loader signed by an accepted third party, with only the intended embedded
trust, or install own PK/KEK/`db` on hardware whose owner can change platform keys.
Both choices need recovery media and an installer policy; neither is performed by
these scripts. MOK enrollment is also outside this fixture. If a deployed platform
uses MOK, retire the old certificate or hash from MOK and verify the removal on
that machine's owner-controlled maintenance path. A `dbx` certificate entry blocks
that signer at firmware/shim level; an image hash entry is narrower.

The UKI carries an `.sbat` section with a project component generation
(`way,1,...` in the initial test image). `sbat-set` updates the unsigned UKI
section before manifest creation and signing. A response to a loader or UKI
vulnerability increments the generation, publishes an SBAT revocation level to
the applicable shim through its authenticated update channel, and ships a
new-generation UKI signed by a nonrevoked key. `release.py revoke` takes the UKI it revokes, requires
that UKI to carry one signature by the certificate being revoked, refuses a new
generation that is not above the one in that UKI, and writes a next generation
SBAT template and a private OVMF `dbx` copy. `sbat-set` refuses a lower
generation and ignores blank rows. The automated refusal test uses `dbx` and
checks the replacement UKI contains generation 2; it does not claim to have
exercised an authenticated SBAT update.

## Offline signing and enrolment

`manifest-create` records artifact basenames and SHA-256 hashes and signs the manifest
with the approval subkey. Each signing command requires `--manifest`, verifies the
approval signature and the exact input hash, then signs a private snapshot of those
bytes. Changed inputs are refused. The artifact list is parsed from the same bytes
whose signature was verified. `manifest-check` does the verification alone and needs
no private key. In production, the build publishes this manifest to the separate
offline approval authority for review and signature; the test fixture combines those
steps with disposable keys. Generated manifest signatures and all private keys stay
under unit scratch.

A role is bound to its certificate by the subject the release root signed
(`CN=Way test release <role>`, or `<role>-<suffix>` for a successor). The approval
certificate must be issued by the root and carry the approval subject; a signing
role must hold the certificate of its own name, issued by the root, with the matching
key. Another subkey's certificate under the approval file name, a self-made
certificate with the right subject, and a manifest signed by the root key are each
refused. Subkey certificates are marked as not being certificate authorities.

`sign-efi` uses the kernel or boot role and `sign-module` the module role. Each
refuses an input that already carries a signature, checks that the result carries
exactly one signature made by its own certificate, and appends a line to
`<manifest>.signed`: the artifact, the signer, and the hashes of the approved input
and of the signed output. That record is what later lets the audit tell a signature
the gate made from any other use of a release key. `module-unsign` removes the
signatures a reused kernel build folder still carries. `sign-model` signs the exact
fs-verity formatted digest and verifies the PKCS#7 envelope. All private material
stays in a caller-supplied directory under `local/tmp/way-releasekeys/` in the test.
Production hardware-token paths and credentials are deliberately outside this fixture.

Signatures are never attributed with `sbverify --cert`: for a signature that embeds
two or more certificates whose root is absent it reports success whatever certificate
it is given (`tests/way-release/host.py` prints the observation).
`tools/release/signatures.py` instead verifies each signature over the file's own
bytes and walks its certificate chain to an explicit anchor.

The verifier expects `/etc/way/boot.enrolment` with `WAYBOOT01` followed by the
SHA-256 digest of the 256 raw bytes for SHA-256 PCRs **0, 2, 4, 7, 8, 9, 11,
12**, in that order. `release.py enrol` verifies the signed UKI against the
release kernel certificate, records hashes of its measured `.osrel`, `.cmdline`,
`.uname`, `.sbat`, `.linux` and `.initrd` sections, and asks `systemd-measure`
for the initial PCR 11 prediction. It accepts the 256-byte PCR input only from
an independently checked known-good boot. `enrol` requires a measured event log,
replays it against all eight PCR values, checks PCR 4 contains the signed UKI's
Authenticode hash and shim/GRUB loads, and checks PCR 11's UKI section events
against the signed section contents. The signed UKI alone does not determine
PCRs 4, 7, 8, 9 or 12; complete release inputs and their load events do. PCRs
0 and 2 depend on platform firmware. PCR 11 can gain later phase measurements,
so the initial `systemd-measure` prediction is reported, while the complete
event-log replay is compared to the live PCR read. The operator still checks
firmware policy, the complete loader path, and the provenance of the PCR read
and event log. The explicit `--test-only-unverified` switch accepts synthetic
PCRs solely for the host fixture.

`ship-enrolment.py` places that approved file into the ext4 root partition of
a private qcow2 release image as root-owned mode `0600`, using a temporary
regular partition file and `debugfs`. It never mounts a host filesystem or
opens a block device. The shipped image is checked with `qemu-img check`.

The release publisher ships the approved enrolment file with the signed image
through an authenticated channel into `/etc/way/boot.enrolment`. The installed
image must not learn a new digest from the audit archive it is asked to verify.
The audit verifier uses `--boot-enrolment ... --require-enrolled` plus a retained
TPM key pin to call a fully quoted boot `anchored=quoted`. A permissive boot can
produce valid quotes of its own PCR state but has a different digest and remains
weak. An `enrol-boot` command run by the deployed machine's root is a diagnostic
measurement, not release approval.

## The signature audit

`tools/release/audit.py IMAGE --keys ... --gate ... --staging ... --vendor ...` reads a
qcow2 image without mounting it (through the bounded readers of
`tests/way-reprobuild/check.py`) and needs no private key. It judges:

- every PE file on the EFI partition, and the kernel inside each UKI;
- every `vmlinuz-*` in `/boot`;
- every kernel module under `/usr/lib/modules`, and every module inside each
  `initrd.img-*` and inside each UKI's initrd.

Each must be **gated-release** (exactly one signature, by a release subkey of the right
role; the signed bytes are ones the gate recorded; the bytes without the signature are
the entry of an approved manifest) or **vendor-only** (every signature verifies under a
vendor anchor). Refused, with the file and the reason named: an unsigned file, a
staging signature, a release signature made outside the gate, a release subkey used
for the wrong kind of file, an unlisted certificate under the release root, an unknown
signer, an extra signature beside a release one, and a signature that does not cover
the file. One case is accepted and counted apart as **vendor-unsigned**: a module
with no signature at all in the module tree of a kernel that is not a release kernel,
which is how the distribution ships its staging drivers; in a release kernel's tree an
unsigned module is refused. A release kernel must have the release module certificate
built in and no staging certificate. The re-signed `/boot/vmlinuz-<release>` inode must be owned by
root, not writable by others, and carry no time later than the source date. Finally
every sector of the disk is searched for the staging certificates, so a staging
signature left in free space by an overwritten file is found too.

Vendor anchors: for PE files, the certificate embedded in the shim that the gate
signed (its unsigned bytes are an approved manifest entry), and the certificates
given with `--vendor`, which the test takes from a private copy of the
distribution's OVMF variable template carrying Microsoft's certificates
(`tools/release/vendor-db.py`); a real release pins them. For modules, the
certificates built into each vendor-only kernel of the same image.

Limits of the audit. Modules outside `/usr/lib/modules` and PE files elsewhere in
the root filesystem are not looked at. A vendor kernel's built-in certificates are
taken whole, its revocation list included, and the shim's own revocation list is not
applied: the audit shows that nothing of ours and nothing unknown signed a vendor
file, not that the vendor would still accept it. GRUB's configuration on the EFI
partition is unsigned, as in the distribution. Validity dates are not judged, as
the firmware does not judge them.

## Test recipe and limits

From the repository root, one command runs the whole sequence and retires the
private test keys however it ends:

```
WL_SECUREBOOT_SCRATCH=$PWD/local/tmp/way-releasekeys/<fresh name> sh tests/way-release/all.sh
```

Its steps can be run one at a time: `WL_RELEASE_KEEP_TEST_KEYS=1 sh
tools/release/build-test-image.sh`, `python3 tests/way-release/host.py`, `sh
tests/way-release/paths.sh`, `WL_RELEASE_KEEP_TEST_KEYS=1 sh
tests/way-release/quote.sh`, `sh tests/way-release/run.sh`, with the same
`WL_SECUREBOOT_SCRATCH`. Every script retires the keys when it fails or is
interrupted; without the flag it retires them on success as well, and `run.sh`
always does. `host.py` and `paths.sh` use no private key of the build, so they
also run after the keys are gone. A scratch directory whose keys were retired
is not resumed: the next build starts a new hierarchy in it and signs everything
again. The kernel is built from `linux/` (kernel `main`)
into `local/build/kernel-release` as the release variant of `kernel/variants.conf`
(the Secure Boot fragments, built by `tools/release/build-kernel.sh`, which gives
Kbuild the module certificate only and has the gate sign every module);
`WL_KERNEL_SRC` and `WL_KERNEL_OUT` select others. `build-test-image.sh` owns that
output for its whole run (`kernel_own` in `tools/kernel-out.sh`: held exclusively,
built without a second lock), then takes the scratch's keys
(`image/secureboot/keys.sh`); `quote.sh` holds the kernel while it boots it. Every
user of the keys holds the scratch's `keys.lock` shared for as long as it uses them:
the build through `secureboot_keys`, `quote.sh` (after its kernel) and `run.sh`
through `release_hold_keys` in `tools/release/common.sh`; a child inherits that hold
with the descriptor and keeps it until it ends. The build makes the release
hierarchy with the lock held exclusively (`release_create_keys`): it writes
`<scratch>/keys-creating` first, `<scratch>/keys-complete` once every key and
certificate of the hierarchy is there, and removes `keys-creating` last. A scratch
with `keys-creating`, or lacking any key or certificate, is retired or an
interrupted creation: the next build removes its hierarchy and makes a new one,
under the same exclusive lock (so it never removes a hierarchy another build is
making), after checking again once it holds the lock (so a hierarchy another
build has just completed is used as it is); a step refuses such a scratch, so none
enters a hierarchy still being made or left half made. `WL_SECUREBOOT_SCRATCH`
must be an absolute path strictly under `local/tmp/way-releasekeys` with no `.`,
`..` or empty component and no symbolic link below that folder, also once
resolved (`release_contained`); any other value is refused before anything is
made or removed, and the folder the reset removes is checked the same way. Key retirement gives up the step's own hold and takes
the lock exclusively on a fresh open, so it waits for every other holder, inherited
ones included, up to `WL_RELEASE_RETIRE_WAIT` seconds (60); it never removes a key
without the lock. It writes `<scratch>/retire-pending` first, checks every removal,
and succeeds only when a complete scan finds no private key anywhere in the scratch
(any file under 64 KiB holding a PEM private key, under any name, outside the
unpacked tools; paths are passed NUL-separated, so spaces in them are no obstacle,
and a part of the scratch the scan cannot read counts as a key left). Retirement
never goes through a link: a `release` or `keys` entry that is a symbolic link
fails the scan and is named, and a key is removed only if it is a regular file, not
a link, strictly inside the resolved scratch with no link on the way; anything else
is refused, so another scratch's keys or a folder outside are never touched. Otherwise it fails with
`private test keys NOT retired`, `retire-pending` stays, and the next release step
to start retires the keys before anything else and refuses to start until it can;
a step also refuses while `retire-pending` is there. A step that refuses for
want of complete keys used none, and leaves whatever keys it found to their run. The
image lands in `local/build/way-releasekeys` (`WL_SECUREBOOT_OUT`).

The build creates a signed image with separate kernel, module and boot test
certificates. The image builder uses its distinct staging project key. After the
manifest gate, `tools/release/resign-image.py` replaces the staging signatures on
this project's own files only: shim, the UKI, the kernel inside the UKI and
`/boot/vmlinuz-<release>`, the release being read from the UKI's `.uname`
section. The distribution's kernel, GRUB, MokManager and second shim copy keep
their vendor signatures. The re-signed kernel inode keeps the owner, mode and
times of the inode it replaces; the blocks of the replaced kernel and the free
clusters of the EFI partition are cleared, and the EFI timestamps are set from
the source date again. The build then runs the audit above (`sh
tools/release/audit.sh` repeats it on the built image) and replaces the
staging image and its metadata in the output folder with a manifest, a hash and
certificate fingerprints of the release image.

`host.py` makes its own throwaway hierarchy and makes each refusal of the gate and
of the audit happen on purpose, one file at a time; it then runs the same audit
program as the build on the built image from certificates alone, and once more on a
private copy in which a staging-signed shim and kernel, an unsigned and a
foreign-signed EFI program, an unsigned and a foreign-signed module and a
user-owned kernel inode were planted, expecting each to be named. The build and the
host check therefore share one audit implementation; they are not independent
implementations. `paths.sh` runs the build-machine path scan of
`tests/way-reprobuild` on the release image. `sh tests/way-release/retire-test.sh`
(host only, no kernel build, no guest) shows that the keys are gone after a step
that fails or receives TERM, INT or HUP even when it was asked to keep them, after
a build that fails once its keys exist, and after an interrupted `host.py`; and,
with a stand-in user holding the keys as `quote.sh` and `run.sh` do, that
retirement waits for it or fails without removing a key, and that the next step
retires the keys once the user has ended; that retirement waits for a child that
inherited the step's hold; that a removal that fails (an unwritable key directory)
keeps `retire-pending`, fails the step and makes the next one refuse, and that a
stray private key under another name is removed; that a step starting while a
stand-in build makes the hierarchy waits for `keys-complete` or refuses; that an
unreadable directory in the scratch keeps `retire-pending` until it can be read;
that keys in a scratch whose path has spaces, and a key named with spaces, are
retired; and that a creation cut off after `approval.key` and before
`approval.crt` is refused and replaced by a new hierarchy; that scratches spelled
with `..`, through a symbolic link, or outside `local/tmp/way-releasekeys` are
refused with nothing removed (decoys outside it stay); that a real build started
while a stand-in creates the hierarchy does not remove it; that two
concurrent creators, both past a barrier that lets each find the scratch
incomplete first, make one hierarchy, once; and that a build whose `release` links
to another scratch's keys or to a folder outside `local/` fails its own retirement
loudly with `retire-pending` kept and nothing at the link's target removed, as a
key file that is itself a link is not removed either.

The judge (`run.sh`) boots the image under Secure Boot, checks that the two modules
the image loads at boot are loaded (the kernel enforces module signatures and was
given the certificate only), adds the old kernel
certificate to `dbx` in a copied OVMF variable store, observes an explicit
bootloader refusal, and boots the same UKI re-signed by a pre-enrolled next
kernel certificate. The quote test independently replays the firmware event log
against eight live PCRs, invokes the release enrolment tool while that guest
waits, and requires the guest's strict `enrolled-quoted` verdict. It also ships
the approved file into a private image and reads it back. A second two-boot
QEMU walk uses the release-produced enrolment with a persistent private TPM and
state disk: the clean source is quoted; a permissive boot forges a fresh valid
quote but gets `recorded-unquoted` under that same enrolment, and strict
verification rejects it. Every walk copies OVMF firmware into its run directory.

The VM owner can replace virtual firmware, TPM state and disk, so the test is
evidence of the protocol, not physical anti-rollback. The root filesystem and
user-space verifier are not authenticated by this Secure Boot chain. A release
needs an update/recovery system, distribution branding removal, a real provider,
hardware key ceremonies, and a policy that closes the vendor-trust boot path.
