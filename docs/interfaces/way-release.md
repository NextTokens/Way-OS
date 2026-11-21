# Release keys, revocation and boot enrolment

This is a release procedure and a QEMU test fixture, not a production key ceremony. The
fixture uses fresh RSA test keys in `local/tmp/way-releasekeys/` for each run. No private key,
firmware variable, MOK entry or TPM belonging to the host is read or changed. The VM uses
copies of OVMF code and variables under `local/`. `tools/release/release.py` creates the
keys and performs the artifact operations; `tools/release/build-test-image.sh` and
`tests/way-release/run.sh` exercise a signed image and a `dbx` revocation;
`tools/release/audit.py` judges the signatures the image ships (its reach and its
limits are in "The signature audit" below).

What the tools do and what they only describe are kept apart in this document. The
tools do what the "Use" column of the table below and the sections after it say, with
test keys that are files on the build machine. The "Custody" and "Rotation and
revocation" columns, and every sentence about production, state what a real release
has to arrange; no script here does it. "What a real release still needs", at the
end, lists those things in one place.

## Trust domains and key custody

| Key | Custody (not done by the tools) | Use (done by the tools, with test keys) | Rotation and revocation (not done by the tools, except where a command is named) |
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

The current image uses the distribution's shim and signed GRUB (superseded for the VM
preview, whose image carries neither: see "Closing the vendor-trust boot path" under
"What a real release still needs" below). A project signature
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
no private key. `manifest-create` both writes the manifest and signs it with the
approval key: in the fixture nobody reviews a manifest and the approval key lies
beside the others, so the gate shows that a signature follows an approved hash, not
that a second party approved it. In production, the build publishes this manifest to
the separate offline approval authority for review and signature. Generated manifest
signatures and all private keys stay under unit scratch.

A role is bound to its certificate by the subject the release root signed
(`CN=Way test release <role>`, or `<role>-<suffix>` for a successor). The approval
certificate must be issued by the root and carry the approval subject; a signing
role must hold the certificate of its own name, issued by the root, with the matching
key. Another subkey's certificate under the approval file name, a self-made
certificate with the right subject, and a manifest signed by the root key are each
refused. Subkey certificates are marked as not being certificate authorities.

`sign-efi` uses the kernel or boot role and `sign-module` the module role. `sign-efi`
refuses a UKI (an input with a `.linux` section) whose `.uname` does not name a kernel
release. Each
refuses an input that already carries a signature, checks that the result carries
exactly one signature made by its own certificate, and appends a line to
`<manifest>.signed`: the artifact, the signer, and the hashes of the approved input
and of the signed output. That record is what later lets the audit tell a signature
the gate made from any other use of a release key. `module-unsign` removes the
signatures a reused kernel build folder still carries. `embed-kernel` (the
release-signed kernel put into the unsigned UKI) and `sbat-set` edit an unsigned
image and leave its PE checksum field zero, not the sum of the bytes before the
edit. The field is harmless either way for booting: the firmware and shim do not
read it and the Authenticode digest leaves it out. It matters to the audit only:
`sbsign` writes the right sum into the signed file, and `sbattach --remove`, with
which the audit recovers the approved bytes, leaves zero, so an approved input that
stated another value would not be found again and its file would be refused. `sign-model` signs the exact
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
event-log replay is compared to the live PCR read. A boot that was not measured
is refused in words of its own (`boot was not measured: ...`): no event log from
the guest, PCR 0, 2, 4, 7, 9 or 11 empty, or a log without the kernel stub's two
PCR 9 measurements (command line and initrd; GRUB's own PCR 9 events do not stand
in for them). `docs/interfaces/way-auditlog.md` gives the reasons under "A boot
that was not measured". The operator still checks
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
qcow2 image without mounting it and needs no private key. The EFI partition is read
through the bounded readers of `tests/way-reprobuild/check.py`; every ext4 filesystem
is walked whole by `tools/release/ext4.py`, which parses the on-disk structures of a
private copy of the partition (no name from the image becomes a host path; a feature
it does not read is an error, never a file left out). It judges:

- every PE file on the EFI partition, and the kernel inside each UKI;
- every `vmlinuz` and `vmlinuz-*` in `/boot`, as a kernel: it must be signed, and its
  inode and built-in certificates are checked. A file is a kernel to the audit only
  under those names there (`/boot` of a filesystem that has `/etc` and `/usr`; any other
  ext4 filesystem is taken as all `/boot`). A kernel image under another name or in
  another place is a PE file like any other below: a wrong signature on it is refused,
  and without a signature it is counted as an unsigned PE file elsewhere;
- every kernel module named as one (`*.ko`, also compressed) in a module tree
  (`/usr/lib/modules`, `/lib/modules`) of any ext4 filesystem, whatever else that
  filesystem's top level holds;
- every other regular file of every ext4 filesystem that is a PE image or a kernel
  module **by its content**, whatever its name and wherever it lies. A PE image is a
  file that starts as one. A module is a relocatable ELF object with the
  `.gnu.linkonce.this_module` section, as it is or under one layer of zstd, gzip or xz;
- every module inside each `initrd.img-*` of `/boot` and inside the initrd of each UKI
  (a UKI found anywhere, its kernel included): a member named as a module, a member
  that is a module by its content, and the data of a hard-link set (members of one
  archive with the same device and inode number that state two or more links) under
  each module name of the set, as the kernel gives every name of a set the data that
  came with any of them. Such a member is reported as `name (data under other)`.

A file with several names (hard links) is judged under every name that makes it a
kernel, an initrd or a module of a tree, so a second name elsewhere does not turn it
into a file of nobody's.

A signature makes its file **gated-release** (exactly one signature, by a release subkey
of the right role; the signed bytes are ones the gate recorded; the bytes without the
signature are the entry of an approved manifest) or **vendor-only** (every signature
verifies under a pinned vendor anchor). Any other signature is refused, with the file
and the reason named: a staging signature, a release signature made outside the gate,
a release subkey used for the wrong kind of file, an unlisted certificate under the
release root, an unknown signer, an extra signature beside a release one, and a
signature that does not cover the file.

A file with no signature is refused where a signature is required: a PE file on the
EFI partition, a kernel in `/boot`, a module in any module tree but that of a vendor
kernel (the tree of a release kernel, a tree named after no kernel of the image, a
module directly under `/usr/lib/modules`), and a module in any initrd but that of a
vendor kernel. Elsewhere it is accepted and counted apart: **vendor-unsigned** for a
module in the tree or the initrd of a vendor kernel, which is how the distribution
ships its staging drivers, and **unsigned** for a PE file or a module anywhere else (the distribution's
unsigned boot loader images under `/usr/lib` and `/boot/grub`, an object someone
built). Nothing that checks signatures runs such a file; a wrong signature on it is
refused like any other.

Whose a module is follows from the kernels: a release kernel is one the gate signed
(`/boot/vmlinuz-<release>`, or the kernel of a release-signed UKI, whose release is its
`.uname`); a vendor kernel is a `/boot/vmlinuz-<release>` judged vendor-only. A
release-signed UKI whose `.uname` is missing, empty or no release name is refused and
is no release kernel (`sign-efi` does not sign one either), and an image with no
release kernel is refused. A module in a tree is held to the kernel that tree names:
it is the vendor's only when that kernel is one judged the vendor's, and a tree that
names no kernel of the image is held to the release rule. A module in an initrd is held to the kernel the initrd belongs
to (the UKI it is in, or the `<release>` of `initrd.img-<release>`), not to the tree its
own path names: in the initrd of a release kernel every module must be signed, and only
the initrd of a kernel judged the vendor's may carry the vendor's unsigned modules.

The preview profile (`--preview`, which `tools/release/audit.sh` uses; owner decision 9) takes
no vendor anchor: `--vendor` is refused, and a release-signed file that embeds a vendor
certificate (a shim) is refused instead of naming one. So no file is vendor-only or
vendor-unsigned there: a file a vendor signed is refused as `signature by an unknown signer
(<subject>); the preview profile takes no vendor anchor`, and a module of a vendor's kernel,
being held to the release rule, as unsigned or so signed. Should a vendor-only or
vendor-unsigned verdict ever reach the profile, it is refused too, under its own name. The
preview ships no vendor kernel, module or loader.

A release kernel must have the release module certificate built in and no staging
certificate. The re-signed `/boot/vmlinuz-<release>` inode must be owned by root, not
writable by others, and carry no time later than the source date. A partition that is
neither FAT32 nor ext4 is refused, except the BIOS boot partition, which holds GRUB's
core image for BIOS boots: no Secure Boot covers it and it is reported as not judged.
Finally every sector of the disk is searched for the staging certificates, so a
staging signature left in free space by an overwritten file is found too (a PE
signature carries its certificate; a module signature does not, which is why modules
are found by the walk above).

Vendor anchors, outside the preview profile, are pinned. `tools/release/vendor-anchors.sha256`
lists the SHA-256 of each vendor certificate the audit accepts in a later hardware profile: the
four Microsoft certificates an OVMF template with Microsoft's keys enrols. The preview profile
uses none of them, and the release test image's build reads no variable file that enrols a
vendor. For PE files the anchors are the certificate embedded in the shim that the
gate signed (its unsigned bytes are an approved manifest entry) and the certificates
given with `--vendor` (`tools/release/vendor-db.py` reads a variable file's `db`, for such a
profile). Either counts only when its
fingerprint is pinned: an unpinned `--vendor` certificate stops the audit with an
error, an unpinned certificate in the release-signed shim refuses the shim, and the
files that chain to it are then refused as signed by an unknown signer. For modules
the anchors are the certificates built into each vendor-only kernel of the same
image, a kernel that itself chains to a pinned anchor. A hardware profile that uses the
pins first checks each fingerprint against the vendor's own publication.

Limits of the audit. A file is recognised by the forms named above: a module or PE
file kept in another encoding (an archive, two layers of compression, a file inside a
disk image or a package) is not seen, and an initrd is looked for only under its name
in `/boot` and inside a UKI. The audit therefore shows that no file of those forms
carries a wrong signature; that no wrongly signed module can be assembled at run time
is the kernel's job (it accepts only the built-in release module certificate). A
regular file larger than 256 MiB that looks like something the audit judges stops it
with an error. A vendor kernel's built-in certificates are taken whole, its revocation
list included, and the shim's own revocation list is not applied: the audit shows
that nothing of ours and nothing unknown signed a vendor file, not that the vendor
would still accept it. GRUB's configuration on the EFI partition is unsigned, as in
the distribution. Validity dates are not judged, as the firmware does not judge them
(two of the pinned Microsoft certificates are past theirs). Filesystems other than
FAT32 and ext4, and ext4 features the reader does not know (inline data in an
attribute, encrypted or case-folded directories, a journal that needs recovery, 64 KiB
blocks, and read-only-compatible features that change what is read or that it does
not know: bigalloc, snapshots, replicas, shared blocks, a pending orphan file), stop
the audit with an error.

Bounds of the audit. Everything the audit reads is the image's word, so no size, count
or pointer of the image decides how long it works or how much it keeps. The red team's
finding RT3-1 (`docs/review/redteam3.md`) was such a case: a file of one byte with a
tree of block pointers past its end kept the ext4 reader walking long after its
deadline. What holds now:

- Time. The whole audit has one deadline (an hour; `--seconds` sets another), asked
  for at every partition, every file judged, every member of an initrd, every piece of
  an initrd's compressed archives and every piece of the disk in the last scan. Each ext4
  filesystem has a shorter one (fifteen minutes), tested before every read of the
  partition. Passing either stops the audit with an error; it is never a verdict.
- A file's map. The reader follows block pointers and extent trees only as far as the
  bytes asked for can need: a pointer past them is not opened, whatever it says. Inside
  them, a block that appears twice in one file's block map (a tree entered twice, a
  map that leads back into itself) is an error, and an extent tree must be what the
  kernel accepts and a search tree besides: each node one level below its parent, no
  empty index, entries in rising order, a node's first entry where its parent says,
  everything under one entry before the next, no node under two entries. A file of `n`
  blocks then costs at most `n` nodes on each of at most five levels.
- A filesystem. The superblock is held to the size of its partition and to the
  kernel's limits before anything is sized by it; a directory entry must pass the
  kernel's checks; and all that is read of one filesystem may be four times its size
  (the audit opens a file at most three times; files that share blocks claim more).
- Memory. A file is read whole only to be judged, up to 256 MiB, and the files of the
  ext4 filesystems kept to be judged may be 4 GiB together, holes counted (the report
  says how much each filesystem had). The PE files of the EFI partition are held under
  the shared readers' own limit instead (2 GiB for a run, 256 MiB a file). The compressed
  archives of one initrd expand to 1 GiB together.
- Signatures. A file may carry 16 signatures and a signature 64 certificates; a file
  with more is refused. The digest of a PE file is computed once for each algorithm,
  not once for each signature; a module's signature blocks, the sections of a PE file
  and what follows a compressed archive are not copied once for each block, section or
  archive.
- An initrd member's header must be hexadecimal digits and nothing else, as the kernel
  requires: a header the kernel would stop at is not read on in another way.

What one step may still cost, because the deadline is asked between steps and not
inside them: one file of up to 256 MiB read or hashed; the payload of one kernel of that
size expanded, up to 1 GiB, in a single step; the copy of one
partition of up to 16 GiB and the scan of one piece of the disk by the shared readers
of `tests/way-reprobuild/check.py`; one run of `sbattach` (stopped after two
minutes). Not bounded by the audit: the size of the disk itself, which the last scan
reads whole until the deadline stops it.

## Test recipe and limits

From the repository root, one command runs the whole sequence and retires the
private test keys however it ends:

```
WL_SECUREBOOT_SCRATCH=$PWD/local/tmp/way-releasekeys/<fresh name> sh tests/way-release/all.sh
```

It starts with the two tests that need no built image, no kernel build and no guest
(they also run alone, in seconds, with throwaway keys of their own that they remove
however they end): `python3 tests/way-release/gate-test.py` and `python3
tests/way-release/audit-test.py`, described below. The other steps can be run one at a
time: `WL_RELEASE_KEEP_TEST_KEYS=1 sh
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
enters a hierarchy still being made or left half made. The guest steps make UNIX
sockets under the scratch (the software TPM's, QEMU's for the walk), and a socket address
holds 107 bytes: `all.sh`, `quote.sh` and `run.sh` first check that the longest of them,
`<scratch>/permissive-run-<8 hex>/tpm.sock`, fits (`release_socket_room` in
`tools/release/common.sh`) and are otherwise refused in a sentence that names the path, its
length and the excess, so the scratch path may be at most 74 bytes. The audit and the path
scan have no such limit (`way-reprobuild.md`). `WL_SECUREBOOT_SCRATCH`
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
fails the scan and is named, a symbolic link named `*.key` or `*.pem` at any depth of
the scratch is named and fails the retirement without being followed or removed, a
folder link at any depth is not entered, and a key is removed only if it is a regular
file, not a link, strictly inside the resolved scratch with no link on the way;
anything else is refused, so another scratch's keys or a folder outside are never
touched. Otherwise it fails with
`private test keys NOT retired`, `retire-pending` stays, and the next release step
to start retires the keys before anything else and refuses to start until it can;
a step also refuses while `retire-pending` is there. A step that refuses for
want of complete keys used none, and leaves whatever keys it found to their run. The
image lands in `local/build/way-releasekeys` (`WL_SECUREBOOT_OUT`).

The build creates a signed image with separate kernel, module and boot test
certificates. The image builder uses its distinct staging project key. After the
manifest gate, `tools/release/resign-image.py` replaces the staging signatures on
these files of the project-controlled boot chain: the removable-path loader (a
distributor-built systemd-boot signed by this project), the UKI
in both of its slots, the kernel inside the UKI and `/boot/vmlinuz-<release>`, the
release being read from the UKI's `.uname` section. Since owner decision 9 the image
carries no distributor kernel or loader to keep a vendor signature
(`tools/release/resign-image.py`). The re-signed kernel inode keeps the owner, mode and
times of the inode it replaces, which must be root's and dated from
`SOURCE_DATE_EPOCH` or the swap is refused; the boot filesystem's own write time is
taken from the source date as well, so two swaps of one partition give the same
bytes whenever they are made. The blocks of the replaced kernel and the free
clusters of the EFI partition are cleared, and the EFI timestamps are set from
the source date again. The build then runs the audit above (`sh
tools/release/audit.sh` repeats it on the built image) and replaces the
staging image and its metadata in the output folder with a manifest, a hash and
certificate fingerprints of the release image.

`gate-test.py` and `audit-test.py` use stand-in files made by
`tests/way-release/fixtures.py`: PE images, a UKI, a kernel image with built-in
certificates, module objects, initrd archives and small GPT disks with an EFI, a boot
and a root filesystem, signed with a throwaway hierarchy and a stand-in for the
kernel's `sign-file`. Nothing in them runs, so they show what the tools read and
decide, not that a signed file boots. `gate-test.py`: the root issues leaf subkeys;
only the certificate the root issued for approval approves a manifest; blank SBAT
rows, a doubled `way` row and a lower generation; a kernel embedded in a UKI whose
section grows by file blocks and then by pages; one signature per file; no signature
for a UKI that names no kernel release; the PE
checksum after an edit and after signing; `revoke` raising the generation (the
firmware tool replaced by a stand-in); the audit's verdict on one PE file and one
module at a time; module signing through the gate, a signer using another key
included; the certificates a release kernel must and must not carry. `audit-test.py`:
the ext4 reader against the files a filesystem was made from (3000 entries in one
folder, a 9 MiB file, a sparse file, hard links) and its refusal of what it does not
read (a journal to recover, an unknown incompatible feature, bigalloc, an unknown
read-only feature, 64 KiB blocks), the same files under the older block map, and a
file of forty pieces behind an extent tree; the reader on hand-made filesystems that no
tool would write, each part under an alarm of twenty seconds (RT3-1's one-byte file
with a pointer tree past its end, block maps that lead back into themselves or twice
into one tree, an extent tree entered again from every entry above, extents out of
order or overlapping, a node on the wrong level, twelve files of the same blocks, a
directory entry that ends four bytes before its block, four superblocks that claim
more than their partition or the kernel's limits allow, an expired deadline, and a
valid tree of three levels that must still be read); the initrd walk by name, by
content and through hard-link sets, a set with two module names included; the
audit's own parsers against counts and sizes a file states (member sizes written
with a sign, a prefix or blanks, two archives against one limit, 6000 small archives
before a long tail, 96 PE sections that claim the same bytes, 17 signatures on a PE
file, 20000 signature blocks on a module, 65 certificates in a signature, files of
holes against the limit of what is kept); the kernel swap
of `resign-image.py` (root-owned, dated from the source date, the same bytes at two
different seconds); a disk a release may ship, which must pass with each file accepted
for its stated reason; the same disk with one file planted for each thing the audit
must find (a staging-signed module under a name that says nothing, a compressed module
signed with the release key outside the gate, a foreign-signed module outside the
module trees, PE files signed outside the gate, by a foreign key and by the staging
key in the root, an unsigned module under another kernel's tree in the initrd of a
release kernel and in that of a release UKI, a staging-signed module behind a
hard-link set, an unsigned module under a program's name, an unsigned module of the
release kernel's tree that has a second name elsewhere, an unsigned module in a tree
named after no kernel of the image, one in the module tree of a filesystem that is no
root, a partition of an unknown kind), where exactly those must be refused; a disk
whose only release-signed kernel is a UKI that names no release, refused twice over; the pins (an unpinned anchor on the
command line, an unpinned certificate in the release-signed shim); and the audit
command itself on two disks with a hostile filesystem (RT3-1's file, which it must
pass over and go on to say that the disk has no release kernel, and a kernel whose
block map leads back into itself, which must stop it with an error), each within two
minutes, and on the good disk with no time allowed.

`host.py` makes its own throwaway hierarchy and makes each refusal of the gate and
of the audit happen on purpose, one file at a time; it then runs the same audit
program as the build on the built image from certificates alone, and once more on a
private copy in which a staging-signed shim and kernel, an unsigned and a
foreign-signed EFI program, an unsigned and a foreign-signed module and a
user-owned kernel inode were planted, expecting each to be named. The build and the
host check therefore share one audit implementation; they are not independent
implementations. `paths.sh` runs the build-machine path scan of
`tests/way-reprobuild` on the release image. `sh tests/way-release/retire-test.sh`
(host only, no kernel build, no guest) starts itself again with default signal
dispositions, because a shell cannot trap a signal it was started ignoring and a
detached runner often ignores INT and HUP; it shows that the keys are gone after a step
that fails or receives TERM, INT or HUP even when it was asked to keep them (and that
under a caller ignoring INT and HUP a step is not ended by them and ends as it would
have, while TERM still retires), after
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
key file that is itself a link is not removed either; and, several folders down in
the scratch, that a folder link is not entered and a key-named link fails the
retirement, is named and stays, with its target, while the scratch's own key at the
same depth goes; a scratch whose path goes through a link several folders down is
refused like one directly below a link.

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

These release and quote walks do not call the full image `on_walk` and do not
assert the live kiosk isolation probe. The full Secure Boot image walk asserts
both kiosk results on a separate private installed copy; the release's signed
medium and its enrolment and quote evidence remain untouched by that probe.

The VM owner can replace virtual firmware, TPM state and disk, so the test is
evidence of the protocol, not physical anti-rollback. The root filesystem and
user-space verifier are not authenticated by this Secure Boot chain.

## What a real release still needs

The tools sign and audit one test image on one machine with keys they make
themselves. None of the following is done by any script here:

- **Key custody.** Every key, the root included, is an unprotected file in one folder
  of the build machine, made minutes before use and deleted after. Offline custody of
  the root, separate holders for the subkeys, hardware tokens and a key ceremony are
  described in the table above and nowhere performed. The test certificates are valid
  for seven days.
- **Independent approval.** `manifest-create` writes and signs a manifest in one step
  with a key beside the signing keys. A release needs the manifest reviewed and signed
  by an authority that the build cannot reach.
- **Retiring a certificate.** A verifier trusts the certificates in its `--keys`
  folder; there is no revocation list for the approval certificate or the subkeys, and
  no tool distributes a replaced certificate to verifiers. `revoke` prepares a `dbx`
  entry and the next SBAT generation as files.
- **Authenticated firmware updates.** The test writes `db` and `dbx` straight into a
  copy of an OVMF variable store. On hardware these are KEK-authorised updates, and
  PK and KEK are platform keys this project does not hold. No SBAT revocation is
  published or exercised, and MOK is not touched.
- **Closing the vendor-trust boot path.** Done for the VM preview (owner decision 9):
  the image carries no shim, no vendor GRUB or MOK manager and no vendor kernel; the
  firmware starts the release-signed UKI itself (current, then previous) or, from a
  store without those entries, the release-signed systemd-boot at the removable path;
  the audit runs with `--preview`, which refuses every vendor-only or vendor-unsigned
  file. This rests on the VM's own variable store, whose `db` holds only the release
  certificates. Hardware whose firmware trusts only Microsoft's keys still needs a shim
  or loader accepted by a third party, or the owner's platform keys: decided at
  hardware acceptance.
- **An authenticated root.** Secure Boot covers the loader, the UKI, the kernel and the
  modules. The root filesystem, the user-space verifier in it and
  `/etc/way/boot.enrolment` are ordinary files: no dm-verity or equivalent protects
  them, and the enrolment file is delivered by writing it into the image.
- **Vendor anchors checked at the source.** The pins were filled from one build
  machine's OVMF template and one image's shim. A release compares them with the
  vendors' publications and reviews every change to the pin file.
- **Module trust over time.** Old signed modules stay valid for an old kernel, the
  sealed model-store ring cannot take a replacement certificate, and nothing here
  rebuilds or revokes on a schedule.
- **Everything around the image**: an update system and a recovery policy for physical
  machines (the VM preview has a recovery procedure run from outside it,
  `docs/preview-recovery.md`), the public name (the image carries a proposed brand in place
  of the distribution's, `image/brand-check.py`), a real model provider, and tests on hardware (the walks run
  in QEMU with a software TPM, where the owner of the VM can replace firmware, TPM state
  and disk).
