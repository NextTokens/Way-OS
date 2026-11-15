# Release keys, revocation and boot enrolment

This is a release procedure and a QEMU test fixture, not a production key ceremony. The
fixture uses fresh RSA test keys in `local/tmp/way-releasekeys/` for each run. No private key,
firmware variable, MOK entry or TPM belonging to the host is read or changed. The VM uses
copies of OVMF code and variables under `local/`. `tools/release/release.py` creates the
keys and performs the artifact operations; `tools/release/build-test-image.sh` and
`tests/way-release/run.sh` exercise a signed image and a `dbx` revocation.

## Trust domains and key custody

| Key | Custody | Use | Rotation and revocation |
|---|---|---|---|
| Offline release root | Kept offline, with separately held recovery material | Certifies the five release subkeys; does not sign artifacts or manifests | Replace through an explicit trust-store transition and recovery image. Compromise requires replacing every descendant and re-establishing the trust root. |
| Manifest approval signer | Separate offline release authority | Signs a reviewed manifest of artifact names and SHA-256 hashes | Rotate its certificate under the release root; refuse manifests signed by retired approval certificates. |
| Kernel/UKI signer | Offline signing workstation or tightly controlled signer | Signs the standalone PE kernel and the UKI, including its kernel, initrd, command line and metadata | Enrol next certificate in firmware `db` before publishing its image. Revoke the old certificate through a KEK-authorized `dbx` update, and retire its boot enrolment digest. |
| Module signer | Separate signing workstation | Signs each module from `modules.order`; the public certificate is compiled into the kernel | Build a kernel with the new public module certificate before changing module signatures. Old signed modules remain valid to an old kernel, so the old kernel's boot path must also be revoked. |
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
new-generation UKI signed by a nonrevoked key. `release.py revoke` writes a next
generation SBAT template and a private OVMF `dbx` copy. The automated refusal
test uses `dbx` and checks the replacement UKI contains generation 2; it does
not claim to have exercised an authenticated SBAT update.

## Offline signing and enrolment

`manifest-create` records artifact basenames and SHA-256 hashes and signs the manifest
with the approval subkey. Each signing command requires `--manifest`, verifies the
approval certificate under the release root and the exact input hash, then signs a
private snapshot of those bytes. Changed inputs are refused. In production, the build
publishes this manifest to the separate offline approval authority for review and
signature; the test fixture combines those steps with disposable keys. Generated
manifest signatures and all private keys stay under unit scratch.
`sign-efi` uses the kernel or boot role and verifies the resulting PE signature.
`sign-module` appends a kernel module signature using the module role and checks
its signer. `sign-model` signs the exact fs-verity formatted digest and verifies
the PKCS#7 envelope. All private material stays in a caller-supplied directory
under `local/tmp/way-releasekeys/` in the test. Production hardware-token paths
and credentials are deliberately outside this fixture.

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

## Test recipe and limits

From the repository root, export the user-scope DBus variables in `RULES.md`,
then run `WL_RELEASE_KEEP_TEST_KEYS=1 sh tools/release/build-test-image.sh`,
`python3 tests/way-release/host.py`, `sh tests/way-release/quote.sh`, and
`sh tests/way-release/run.sh`, in that order. For a fresh build, use a fresh
unit scratch directory via `WL_SECUREBOOT_SCRATCH` under
`local/tmp/way-releasekeys/`. The build uses kernel `linux/main` by default;
`WL_KERNEL_SRC` may select an existing kernel tree. The build defaults to retiring
its private test keys on exit; the documented flag retains them through the host, quote and
revocation tests. `tests/way-release/run.sh` retires them on exit. Once private
keys are retired, that scratch directory cannot be resumed.
The build creates a signed image with separate kernel, module and boot test
certificates. The image builder uses its distinct staging project key; the release
tool replaces the staging signatures on shim, UKI, and `/boot/vmlinuz-*` only after
the manifest gate. It replaces the nested `.linux` PE payload with the release
signed standalone kernel. The build and host check independently extract all three
artifacts, require an exact match to each gated signing output, verify the release
certificate and approved unsigned hash, and reject the staging signature.
Host refusal cases add a staging signature to a private copy of the image,
substitute a release key for the project key, and sign a manifest with the root key.
Distribution signed GRUB and other distribution binaries
retain their vendor signatures. The judge boots that image under Secure Boot, adds the old kernel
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
