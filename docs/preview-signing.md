# Preview download signing

How a preview release is packaged, signed, published and verified, and who holds the
keys. The owner's decision of 2026-11-18 (`DECISIONS.md`, decision 7): **a dedicated
preview download-signing key, with a custodian and a backup holder, separate from the
Secure Boot keys and from the eventual release keys**; GitHub Releases is preferred
while the packaged image fits its asset limit and suits the testers, and the packaged
size is measured, not assumed.

The Debian builder guest packages the disk and enrolled firmware variables with
`tools/preview/package`.
The custodian signs the resulting manifest on their own machine. A reader can
verify the download offline with `tools/preview/verify` and check a matching
source companion with `tools/preview/verify-sources`. The host tests in
`tests/way-tools/preview.sh` exercise the signing procedure with disposable keys. The first holder-authorized
preview download and signing fingerprints are pending.

## What this key is, and what it never is

The preview download-signing key signs **downloads only**: the manifest of a preview
release that a tester downloads and verifies before booting. It is **never a Secure
Boot key and never a release key**. Those are X.509 certificates with their own gate,
enrolment and custody, described in `docs/interfaces/way-release.md`, and held by
different people.

The separation does not rest on procedure alone:

- **Different formats and trust domains.** A preview key is an OpenSSH ed25519 key
  whose detached signature uses the fixed namespace `way-preview`. The image
  signature is `MANIFEST.sig` and the source signature is `SOURCES-MANIFEST.sig`. A
  Secure Boot or release signature is X.509/PKCS#7 (Authenticode, module signatures,
  the manifest gate of `tools/release/`). Neither side's verifier reads the other's
  format: firmware, the kernel's module check and the release gate accept nothing an
  OpenSSH key can produce, and `tools/preview/verify` accepts nothing they produce.
- **Signing tools.** `tools/preview/sign` accepts the image and source manifest
  formats, identified by `WAYPREVIEW01` and `WAYSOURCES01`. The boot and release
  signers use their own keys and signing procedures.
- **Different holders.** The custodian and the backup holder hold no release key, and
  the release-key holders hold no download key. A key compromise on either side
  reaches nothing of the other.

## The signature format, and why

A tester on a common Linux distribution must verify **offline**, with tools they
already have, from a published public key and its fingerprint. Three candidate
formats, all detached signatures over the manifest:

| Format | On this machine | On a common distribution | What a tester must do |
|---|---|---|---|
| OpenSSH signatures (`ssh-keygen -Y sign` / `-Y verify`) | yes (OpenSSH 10.2) | `openssh-client`, installed by default on general-purpose distributions, 8.2 (2020) or newer for `-Y` | `ssh-keygen -Y verify` with the published `allowed_signers` file; or `tools/preview/verify` |
| OpenPGP detached signature (`gpg --detach-sign`) | yes | `gpg`, common but not universal, and often absent from minimal and container images | import the key into a keyring, then `gpg --verify` |
| minisign / signify | **no** | rarely installed by default | install the tool first |

**OpenSSH signatures are chosen.** The client is the closest thing to a tool every
Linux tester already has; verification needs no keyring, no trust database and no
configuration — an `allowed_signers` file of one line per authorised key, compared by
fingerprint; the exit status is reliable (checked: 0 for a good signature, failure for
altered bytes, a wrong key, a wrong namespace or a wrong identity); ed25519 keys are
small and their fingerprints short enough to compare by eye; and a file with several
keys gives two holders and rotation without changing the format.

What speaks against the others: `gpg --verify` exits 0 for a cryptographically good
signature from a key the tester has not trusted, leaving the fingerprint check
advisory — easy to skip, and the failure mode is exactly the one that matters for a
download; minisign and signify are the exact right shape but are not installed here
and are not standard on tester machines.

## The systems the tools are written for

The three tools are POSIX `sh` scripts written for **Linux**: any `sh` (dash, bash,
BusyBox ash) with GNU coreutils, uutils coreutils or BusyBox. Each sets the C locale
for itself, so the tester's language settings change nothing.

- `verify` (the tester) needs `ssh-keygen` from OpenSSH 8.2 or newer, `sha256sum`,
  `awk`, `head`, `wc`, `tr`, `cut`, `mktemp`, and `zstd` only in the split fallback
  form. Sizes are read so that a `wc` that pads its number with spaces (the BSD one)
  still compares right; the scripts are not tested on BSD or macOS, where `sha256sum`
  is usually absent — a tester there uses the manual commands below with
  `shasum -a 256`.
- `sign` (the custodian and the backup holder) needs OpenSSH 8.2 or newer, `realpath`,
  and git 2.31 or newer when it runs from a git checkout (to find every worktree of the
  repository, below).
- `package` runs on the project's build machine and needs `qemu-img` built with qcow2
  zstd compression, `zstd` and GNU `split`.

## The packaged form and the manifest

The default form is a standalone qcow2 with compressed clusters. An earlier-base
release test image of 3,410,296,832 bytes as
an uncompressed qcow2 packs to **1,387,331,584 bytes** as a qcow2 with zstd-compressed
clusters (`qemu-img convert -c -o compression_type=zstd`), and that file **boots as it
is**: QEMU reads compressed clusters transparently, so the tester downloads one image
asset and uses it directly, with no unpacking step and no extra tools. That is 1.29
GiB, under GitHub's limit of 2 GiB (2,147,483,648 bytes) per asset with 725 MiB
of margin, and under the 1.9 GiB gate below. Beside it ships one small second asset:
the firmware variable file the tester's virtual machine needs to boot the image (an
OVMF variable store; its contents come from the image build's key enrolment, not from
this tooling, which only packages, signs and checks the file's bytes).

Every tool ends with exactly one last line: `<tool>: PASS ...`, or `<tool>: FAIL`
followed by the check that failed. No other path ends a tool — also not a command that
breaks under it, nor a signal — so the last line is always the verdict.

- **`sh tools/preview/package IMAGE VARSFILE OUTDIR VERSION [GATEBYTES]`** makes the
  assets and the `MANIFEST` from a built image, into an empty output directory. The
  image must stand alone (one with a backing or data file is refused). It converts
  the image to a compressed qcow2, with the layout options pinned; if that asset would
  reach the gate (default 1.9 GiB = 2,040,109,465 bytes, keeping margin under the
  2 GiB hosting limit), it falls back to the split form: one zstd stream of the
  original image, split into parts of at most the gate, which `verify` reassembles.
  The same input and the same `qemu-img` and `zstd` give the same bytes: every step is
  deterministic and the manifest carries no time, path or host name. The manifest
  names every asset of every group with its size and SHA-256, plus the size and
  SHA-256 of the image the tester must end up with. This manifest covers the
  `image` and `vars` groups. The [source bundle](#verify-the-matching-source-bundle)
  has its own signed manifest bound to this image manifest.
- **`sh tools/preview/sign MANIFEST KEY`** writes a detached OpenSSH signature
  beside the supplied image or source manifest, with the suffix `.sig` and the
  namespace `way-preview`. The key comes by path
  at run time and must lie **outside the repository**: the repository is public and a
  private key never lives where it could be committed. `sign` decides this on physical
  paths (every symbolic link resolved, on the key's side and the repository's), for
  every place the repository has — the checkout `sign` was called from, the git
  directory, and every worktree git lists — so neither a link nor a second worktree
  gets a key past it. A stale signature never survives a new signing: `ssh-keygen`
  asks before overwriting and, told nothing, keeps the old file while exiting 0, so
  `sign` removes the old signature first (a link standing there is removed, never
  written through) and checks that the one left covers the manifest's bytes.
- **`sh tools/preview/verify MANIFEST SIGNERS [OUT]`** is what a tester runs. It
  prints the fingerprints of the published keys, takes one private copy of the
  manifest (at most 1 MiB), checks that copy's signature against the keys (the
  `allowed_signers` file, or a bare public key) **before it reads any more of it than
  the first line**, then reads the same copy strictly (printable ASCII, single
  spaces, fixed lines in a fixed order, plain names that cannot leave the release
  folder), checks every asset — a regular file of the release folder, the right size,
  the pinned SHA-256 — and finally the image the tester ends up with: for the default
  form the one image asset itself, for the split form the parts put back together and
  unpacked. Any failed check stops with a sentence naming it, and nothing partial is
  left behind: the split image is written to a private temporary file beside `OUT`,
  removed however `verify` ends, and renamed to `OUT` only once its size and SHA-256
  are right.

`SIGNERS` for a tester is the published `download-key/preview-signers` file of this
repository (below), or any single public key taken from it.

## The two holders, and their two keys

Roles, not names. Which two people fill them is a fact the owner supplies; until they
are named, no real key is made.

Decision 7's "dedicated preview download-signing key, with a custodian and a backup
holder" is implemented as **one dedicated signing role with two key pairs**:

- **The custodian** has a key pair of their own and signs preview releases.
- **The backup holder** has a key pair of their own, generated the same way, and signs
  when the custodian cannot.
- **Both public keys** stand in the published signers file, each on its own line under
  the principal `way-preview`. A signature by either verifies; a tester's `verify`
  prints which key signed.
- **No private key material is ever copied or shared**, between the holders or with
  anyone else. Each holder's passphrase is their own. Losing one key loses nothing: the
  other holder keeps signing, and the lost key's line is changed in the signers file
  (below).

Each holder generates their key **away from this machine** (and away from any build
host): on a personal machine that is offline for the purpose, or on dedicated media,
with `ssh-keygen -t ed25519 -C way-preview-<role>-<year>` and a passphrase. Each keeps
the key file on encrypted removable media, together with a printed copy of the public
key and its fingerprint, and mounts the media only while signing. Neither holder keeps
a key on a networked machine's disk, in the repository, in a backup of either, or in
any agent's reach.

**Not chosen: one key with a sealed copy for the backup holder.** It was considered and
set aside, because a copy of a private key is a second place it can leak from, and a
sealed copy is only usable if its passphrase travels with it (or the copy is
re-encrypted under a second passphrase, which means handling the key in the clear once
more). Two key pairs give the same continuity with no copy at all, a signature that
says which holder made it, and a loss or exposure that is confined to one line of the
signers file. The cost — a tester's signers file holds two lines instead of one — is
nil for the tester, who takes the file whole.

## Publishing the public keys and the fingerprints

The public keys are published in two places, and a tester should take them from the
repository, which is the more durable of the two:

- `download-key/preview-signers` in this repository — the `allowed_signers` file
  `verify` takes, one `way-preview <key> <comment>` line per holder and no options on
  any line;
- the text of every preview release, which states the fingerprints of both keys and
  which of them signed that release.

The file does not exist yet, because no preview key exists yet; it is added in the
commit that publishes the first keys. Every change to it later — a key added, a key
removed — is **a reviewed change to the repository**, its own commit with its reason,
and that review is what rotation is: no tool signs a rotation, and none is needed,
because the repository's history is the record of which keys were authorised when.
`verify` prints the fingerprints of the keys it was given and the one that signed, so a
tester compares those lines with the published ones — the one anchored place where
trust is decided. The repository connection carries its own authentication (HTTPS); a
tester who wants stronger anchoring takes the fingerprints from a second, independent
channel.

## Signing a preview (the custodian, or the backup holder)

1. Build the preview image and the firmware variable file the ordinary way, from the
   release line, so the byte-identical build evidence covers what is packaged.
2. Package: `sh tools/preview/package IMAGE VARSFILE OUTDIR <version>`, with `OUTDIR`
   a scratch directory outside the repository. Its last line must be
   `package: PASS`; note the form it names.
3. Read the `MANIFEST`: every asset present, the version right, and the image record
   against the build. In the **default form** the image record is the compressed qcow2
   asset `package` made, so its size and SHA-256 are not the build's own; check
   instead that `qemu-img compare IMAGE OUTDIR/way-preview-<version>.qcow2` reports
   the images identical. In the **split form** the image record is the build's image
   itself: its size and SHA-256 must equal the build's own record. This is the review
   step — the signature says "these bytes", and these bytes must be what was meant.
4. Sign, with your own key by path:
   `sh tools/preview/sign OUTDIR/MANIFEST /media/.../way-preview-key`. Enter the
   passphrase at the prompt (it is asked on the terminal). `sign` shows what
   `ssh-keygen` reports as one line, then its verdict: the last line must be
   `sign: PASS`; `MANIFEST.sig` is the only new file.
   For a source companion, use the same signing tool on `SOURCES-MANIFEST`.
   It writes `SOURCES-MANIFEST.sig` beside that manifest.
5. Verify once as a tester would, against the published signers file:
   `sh tools/preview/verify OUTDIR/MANIFEST download-key/preview-signers`, and in the
   split form name an output path **outside** `OUTDIR`
   (`... download-key/preview-signers /some/scratch/image.qcow2`): without one, the
   unpacked image is written into `OUTDIR`, which is published next. The last line must
   be `verify: PASS`.
6. Publish `OUTDIR` as the release (below), with nothing else in it. Keep the scratch
   until the release is confirmed, then delete it.

## Verifying a download (the tester)

With the repository's tool:

```
sh tools/preview/verify MANIFEST download-key/preview-signers
```

Its last line is the verdict: `verify: PASS ...`, or `verify: FAIL` and the check that
failed.

To check the detached signature manually, set `signers` to the absolute path
of the trusted OpenSSH **allowed signers file**. It contains a line such as
`way-preview ssh-ed25519 <public-key-data>` for each authorized key. The project
verifier also accepts a single bare public key. The direct OpenSSH command
requires the principal in the allowed signers file. Run this in the directory
containing the downloaded image manifest.

```sh
ssh-keygen -Y verify -f "$signers" -I way-preview -n way-preview \
    -s MANIFEST.sig < MANIFEST
```

Continue only if the command succeeds and the signer fingerprint it prints
matches the one obtained independently. For every `asset` line, compare the
downloaded file's byte count (`wc -c < "$asset"`) and SHA-256
(`sha256sum < "$asset"`) with the size and digest in that line.
For a split packet, assemble the verified parts in their numbered order and
also check the size and SHA-256 against the manifest's `image` line.
The project verifier performs those checks itself.

## The layout of a GitHub release

| Asset | What it is |
|---|---|
| `way-preview-<version>.qcow2` | the image, a qcow2 with zstd-compressed clusters; boots as it is |
| `way-preview-<version>-vars.fd` | the firmware variable file for the tester's VM |
| `MANIFEST` | every asset with size and SHA-256, and the image record |
| `MANIFEST.sig` | the detached signature by one holder's preview key |

GitHub lists the release assets together. When downloading a packet with matching
sources, create two directories and keep each original filename.

| Directory | Files to save there |
|---|---|
| `packet/image/` | `MANIFEST`, `MANIFEST.sig`, the enrolled `-vars.fd` file, and either the standalone `.qcow2` or every numbered `.qcow2.zst.partNNN` |
| `packet/sources/` | `SOURCES-MANIFEST`, `SOURCES-MANIFEST.sig`, `SOURCES-INDEX.tsv`, `notices.tar.zst`, `sources-project.tar.zst`, `sources-kernel.tar`, and every numbered `sources-debian-partNNN.tar` |

Keep the trusted signers file and independently obtained fingerprints outside
these two directories. The full source check expects precisely the source
assets named in its manifest alongside the manifest and its signature. Check
out the guide and verifier repository revision identified in the release text,
independently of the image's own source revision.

The split fallback (if an image asset would ever reach the gate) adds
`way-preview-<version>.qcow2.zst.part001`… instead of the single image asset, and the
release text says so. GitHub accepts up to 1,000 assets per release and requires
each file to be smaller than 2 GiB. Count the manifests, signatures, firmware and
source companions together with the image parts. The default packaging gate keeps
each image or firmware asset at or below 1.9 GiB. [GitHub release limits](https://docs.github.com/en/repositories/releasing-projects-on-github/about-releases#storage-and-bandwidth-quotas).

In a Debian 13 test packet,
the bootable qcow2 was 733,675,520 bytes, the enrolled variables were 540,672
bytes and the largest signed source asset was 2,008,719,360 bytes. Measure the
actual assets for each release. Include the preview version, the image's source
revision, the guide and verifier revision to check out (independently of the
image's source revision), its testing limits,
both fingerprints and which key signed, the verification commands, the KVM recipe,
the guide and security policy, and the preview's update policy in the release text. Nothing in the release text overrides the
manifest — sizes and hashes live there, under the signature.

> **Update and recovery contract:** This preview has no in-place update or
> rollback. A new preview means a new virtual disk and explicit migration of
> user data. The “previous” UKI is a copy of the same build, not an older
> release. Debian's update timers remain disabled.

The tester's exact [KVM, OVMF and software-TPM recipe](preview-vm.md) starts from
the verified assets. A fresh Debian reader booted the test-signed preview and
reached GDM. See the [project status](STATUS.md) for the full reader gate.

## Verify the matching source bundle

Use the repository revision identified for the guide and verifier —
independently of the image's own source revision — together with its pinned
tool root described in the
[recovery prerequisites](preview-recovery.md#what-you-need). An image's build
source revision can predate consumer verifier support added later: for example,
the frozen `4bd9631f` engineering image uses the split form, while
`tools/preview/verify-sources` in `4bd9631f` refuses `--disk` for split
packages; hosted revision `99a29ed922a2701f0c84ac7cf7d200ed5bf678d8`
introduced split support for `--disk`, and later tested hosted checkouts
qualify. Set `packet` to the
directory containing `image/` and `sources/`, `signers` to the trusted allowed
signers file, and `image_fingerprint` and `source_fingerprint` to the signing
fingerprints obtained independently for those manifests. If the same holder
signed both, use the same fingerprint for both.

Run this block from the checkout root for either image form. Verification needs
Python 3, Git, zstd and the pinned `qemu-img`; see the
[Debian 13 host prerequisites](preview-vm.md#debian-13-host-prerequisites) for
the exact Debian package names. Keep the downloaded assets in
place. For a read-only checkout, set `WAY_PREVIEW_WORKDIR` to a writable
directory before running this block (and set `WL_TOOLROOT` if the pinned Debian
tool root lives outside that checkout). It defaults to `local/tmp` in the
checkout. Allow space there for a source asset of up to 1.9 GiB and for disk
inspection. A split packet also needs room for two reassembled images
while the source verifier independently checks the parts.

```sh
(
    set -eu
    export LC_ALL=C
    : "${packet:?set the packet directory}" "${signers:?set the trusted signers file}"
    : "${image_fingerprint:?set the image signer fingerprint}"
    : "${source_fingerprint:?set the source signer fingerprint}"
    umask 077
    work_root=${WAY_PREVIEW_WORKDIR:-local/tmp}
    mkdir -p -- "$work_root"
    work_root=$(CDPATH= cd -- "$work_root" && pwd -P)
    work=$(mktemp -d "$work_root/preview-source.XXXXXXXX")
    trap 'rm -rf -- "$work"' 0
    trap 'exit 1' HUP INT TERM
    TMPDIR=$work
    WAY_PREVIEW_WORKDIR=$work
    export TMPDIR WAY_PREVIEW_WORKDIR

    if ! sh tools/preview/verify "$packet/image/MANIFEST" "$signers" \
            "$work/assembled" > "$work/image.log" 2>&1; then
        cat "$work/image.log" >&2
        exit 1
    fi
    cat "$work/image.log"
    signed_by=$(awk '/^verify: Good / {print $NF}' "$work/image.log")
    [ "$signed_by" = "$image_fingerprint" ] || { echo 'Image signer mismatch' >&2; exit 1; }

    # The final PASS line gives the basename from the authenticated manifest.
    name=$(awk 'END {
        if ($1 == "verify:" && $2 == "PASS" && $3 == "image" &&
            $4 ~ /^[A-Za-z0-9][A-Za-z0-9_.+-]*$/) print $4
        else exit 1
    }' "$work/image.log")
    if [ -f "$work/assembled" ]; then
        mkdir "$work/disk"
        disk="$work/disk/$name"
        mv -- "$work/assembled" "$disk"
    else
        disk="$packet/image/$name"
    fi

    if ! sh tools/preview/verify-sources --image "$packet/image/MANIFEST" \
            --disk "$disk" "$packet/sources/SOURCES-MANIFEST" "$signers" \
            > "$work/source.log" 2>&1; then
        cat "$work/source.log" >&2
        exit 1
    fi
    cat "$work/source.log"
    signed_by=$(awk '/^verify-sources: Good / {print $NF}' "$work/source.log")
    [ "$signed_by" = "$source_fingerprint" ] || { echo 'Source signer mismatch' >&2; exit 1; }
)
```

The disk passed to `--disk` must retain the signed image basename, including for
a split packet. The VM recipe's working copy named `medium.qcow2` serves a
different purpose. A successful full check prints `verify-sources: PASS` and
the block exits 0. Checking only selected assets with `--only`, or omitting
`--disk`, gives at most `PARTIAL` (exit 2).

## Rotation, loss and exposure

Every change below is a reviewed change to `download-key/preview-signers` in the
repository; none needs a tool beyond `sign` for the releases themselves.

- **Rotation on schedule.** The holder whose key rotates generates a new key away, as
  above. A reviewed commit adds its line to the signers file (old and new verify
  during the transition); releases are signed with the new key; a later reviewed
  commit removes the old line, saying why, once no current release needs it.
  Signatures made by the removed key stop verifying under the current file — that is
  intended; releases still offered are re-signed with `sign` by a current holder, or
  retired.
- **Exposure** (a key, or its media with the passphrase, may be in other hands; a key
  lost where someone could find it counts as exposed). A reviewed commit removes the
  exposed key's line immediately; the release assets it signed are deleted from every
  host they are on; the other holder re-signs or publishes a new release; and the
  release text states plainly what happened and from when the remaining key speaks.
  The holder generates a new key, added by another reviewed commit. This key signs
  downloads only: exposure touches nothing of Secure Boot or the release keys.
- **Loss** (a key destroyed, for example by media failure, with no copy anywhere). The
  other holder keeps signing; nothing is lost. The holder who lost theirs generates a
  new key, and a reviewed commit adds its line and removes the lost one.
- **Both keys lost or exposed.** Both holders generate new keys; a reviewed commit
  replaces both lines; the release text states that downloads signed by the old keys
  are no longer verified by the current signers file (a tester who needs assurance
  takes a new release).
- **Neither holder available.** The owner names the holders; the owner also decides
  what happens when neither can act. Until then, no release is signed.

## When another host would be chosen

GitHub Releases is preferred while it fits and suits the testers. Another host is
chosen when: an asset would reach the gate and stay there (the split fallback works
but costs every tester the reassembly step, and a host without a per-asset limit
would keep the no-unpacking form); GitHub's limits or terms change; the testers need
bandwidth, availability or geography GitHub does not serve; or downloads must survive
independently of one company's platform. The manifest and signature travel with the
files unchanged — nothing in them names a host — so a move, or a mirror beside the
primary, is a copy plus the same published fingerprints, and `verify` needs no change.

## What this tooling does not do

- No key exists yet, and no key is created, stored or committed by anything here. The
  tests make throwaway keys in scratch at run time, delete them however they end, and
  scan for private-key material that stayed behind.
- Revocation is the removal of a line from the published signers file (and of the
  assets); there is no revocation protocol, no expiry in the signature, and no
  notice to a tester who cached an old signers file beyond the release text and the
  repository history.
- The signature covers the manifest and the manifest covers the assets; the public
  keys' authenticity rests on where the tester got them, anchored by the fingerprints.
- The compressed qcow2 asset is checked for structural integrity at packaging
  (`qemu-img check`) and its disk bytes are compared with the input in the host test;
  that a downloaded image boots is proven by the image walks, not by `verify`.
- The packaged bytes are reproducible for the same `qemu-img` and `zstd`; another
  version of either may lay the same image out differently. The manifest pins the bytes
  that were signed either way.
