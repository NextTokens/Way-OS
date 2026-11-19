# Preview download signing

How a preview release is packaged, signed, published and verified, and who holds the
key. The owner's decision of 2026-11-18 (`DECISIONS.md`, decision 7): **a dedicated
preview download-signing key, with a custodian and a backup holder, separate from the
Secure Boot keys and from the eventual release keys**; GitHub Releases is preferred
while the packaged image fits its asset limit and suits the testers, and the packaged
size is measured, not assumed.

The tools are `tools/preview/package`, `tools/preview/sign` and `tools/preview/verify`,
and the host cases that prove them are `tests/way-tools/preview.sh`, run by
`tests/way-tools/run.sh`. Nothing here touches the network, a guest or the hosting
machine, and no real key exists yet: the tests prove the tools and the procedure with
throwaway keys made in scratch at test time and deleted after.

## What this key is, and what it never is

This key signs **downloads only**: the manifest of a preview release that a tester
downloads and verifies before booting. It is **never a Secure Boot key and never a
release key**. Those are X.509 certificates with their own gate, enrolment and
custody, described in `docs/interfaces/way-release.md`, and held by different people.

The separation does not rest on procedure alone:

- **Different formats and trust domains.** This key is an OpenSSH ed25519 key whose
  signature lives in `MANIFEST.sig` under the fixed namespace `way-preview`. A Secure
  Boot or release signature is X.509/PKCS#7 (Authenticode, module signatures, the
  manifest gate of `tools/release/`). Neither side's verifier reads the other's
  format: firmware, the kernel's module check and the release gate accept nothing an
  OpenSSH key can produce, and `tools/preview/verify` accepts nothing they produce.
- **Different tools and directories.** `tools/preview/` and `tools/release/` share no
  code, read no common key store, and are run by different roles. `sign` additionally
  refuses every input that is not a preview `MANIFEST`, so the download key cannot be
  used to sign boot material or release artifacts even by mistake.
- **Different holders.** The custodian and the backup holder of this key hold no
  release key, and the release-key holders hold no download key. A key compromise on
  either side reaches nothing of the other.

## The signature format, and why

A tester on a common Linux distribution must verify **offline**, with tools they
already have, from a published public key and its fingerprint. Three candidate
formats, all detached signatures over the manifest:

| Format | On this machine | On a common distribution | What a tester must do |
|---|---|---|---|
| OpenSSH signatures (`ssh-keygen -Y sign` / `-Y verify`) | yes (OpenSSH 10.2) | `openssh-client`, installed by default on general-purpose distributions, 8.2 (2020) or newer for `-Y` | `ssh-keygen -Y verify` with a two-line `allowed_signers` file; or `tools/preview/verify` |
| OpenPGP detached signature (`gpg --detach-sign`) | yes | `gpg`, common but not universal, and often absent from minimal and container images | import the key into a keyring, then `gpg --verify` |
| minisign / signify | **no** | rarely installed by default | install the tool first |

**OpenSSH signatures are chosen.** The client is the closest thing to a tool every
Linux tester already has; verification needs no keyring, no trust database and no
configuration — an `allowed_signers` file of one line per authorised key, compared by
fingerprint; the exit status is reliable (checked: 0 for a good signature, failure for
altered bytes, a wrong key, a wrong namespace or a wrong identity); ed25519 keys are
small and their fingerprints short enough to compare by eye; and a file with several
keys gives rotation and backup signing without changing the format.

What speaks against the others: `gpg --verify` exits 0 for a cryptographically good
signature from a key the tester has not trusted, leaving the fingerprint check
advisory — easy to skip, and the failure mode is exactly the one that matters for a
download; minisign and signify are the exact right shape but are not installed here
and are not standard on tester machines.

What a tester needs: `ssh-keygen` from `openssh-client` 8.2 or newer, `sha256sum`,
`cat` and `wc` — and `zstd` too, but only in the split fallback form (below). The
manual commands, with no need for this repository's scripts, are in "Verifying a
download".

## The packaged form and the manifest

The default form is the measured one. A release test image of 3,410,296,832 bytes as
an uncompressed qcow2 packs to **1,387,331,584 bytes** as a qcow2 with zstd-compressed
clusters (`qemu-img convert -c -o compression_type=zstd`), and that file **boots as it
is**: QEMU reads compressed clusters transparently, so the tester downloads one image
asset and uses it directly, with no unpacking step and no extra tools. That is 1.29
GiB, under GitHub's limit of 2 GiB (2,147,483,648 bytes) per asset with 725 MiB
of margin, and under the 1.9 GiB gate below. Beside it ships one small second asset:
the firmware variable file the tester's virtual machine needs to boot the image (an
OVMF variable store; its contents come from the image build's key enrolment, not from
this tooling, which only packages, signs and checks the file's bytes).

The tools and their uses:

- **`sh tools/preview/package IMAGE VARSFILE OUTDIR VERSION [GATEBYTES]`** makes the
  assets and the `MANIFEST` from a built image, into an empty output directory. It
  converts the image to a compressed qcow2; if that asset would reach the gate
  (default 1.9 GiB = 2,040,109,465 bytes, keeping margin under the 2 GiB hosting
  limit), it falls back to the split form: one zstd stream of the original image,
  split into parts of at most the gate, which `verify` reassembles. The same input
  gives the same bytes: every step is deterministic and the manifest carries no time,
  path or host name. The manifest names every asset of every group with its size and
  SHA-256, plus the size and SHA-256 of the image the tester must end up with; the
  `image` and `vars` groups exist today and further groups (a source bundle, later)
  are verified the same way.
- **`sh tools/preview/sign MANIFEST KEY`** writes `MANIFEST.sig`, a detached OpenSSH
  signature under the namespace `way-preview`, and nothing else. The key comes by path
  at run time. A key inside this repository is refused — the repository is public and
  a private key never lives where it could be committed (the project's untracked
  `local/` scratch is the one tolerated exception, so the host tests can exercise the
  tool with throwaway keys; a real key is kept outside). A stale signature never
  survives a new signing: `ssh-keygen` asks before overwriting and, told nothing,
  keeps the old file while exiting 0, so `sign` removes the old signature first and
  checks that the one left covers the manifest's bytes.
- **`sh tools/preview/verify MANIFEST SIGNERS [OUT]`** is what a tester runs. It
  prints the fingerprint of the published key(s), checks the manifest's signature
  against them (an `allowed_signers` file or a bare public key), then every asset
  against the manifest — there, the right size, the pinned SHA-256 — and finally the
  image the tester ends up with: for the default form the one image asset itself, for
  the split form the parts put back together and unpacked. Any failed check stops
  with a sentence naming it, and nothing partial is left behind.

`SIGNERS` for a tester is the published `download-key/preview-signers` file of this
repository (one `way-preview <key>` line per authorised key), or any single public
key file taken from it.

## The two holders

Roles, not names. Which two people fill them is a fact the owner supplies; until they
are named, no real key is made.

- **The custodian** holds the private key and signs preview releases. The key is
  generated **away from this machine** (and away from any build host): on a personal
  machine that is offline for the purpose, or on dedicated media, with
  `ssh-keygen -t ed25519 -C way-preview-<year>` and a passphrase. The custodian keeps
  the key file on encrypted removable media, together with a printed copy of the
  public key and its fingerprint, and mounts the media only while signing.
- **The backup holder** keeps a sealed copy of the same key file and can sign when
  the custodian cannot. The copy is sealed and stored apart (different location,
  different person), and the passphrase is not shared: if the custodian becomes
  unavailable, the owner decides what happens to the key — normally rotation to a
  newly generated key, signed into the signers file by whoever can sign then.

Neither holder keeps the key on a networked machine's disk, in the repository, in a
backup of either, or in any agent's reach. The passphrase is each holder's own.

## Publishing the public key and the fingerprint

The public key is published in two places, and a tester should take it from the
repository, which is the more durable of the two:

- `download-key/preview-signers` in this repository — the `allowed_signers` file
  `verify` takes, one `way-preview <key>` line per authorised key — with
  `download-key/preview.pub` beside it for the fingerprint;
- the text of every preview release, which states the fingerprint of the key that
  signed it.

The files do not exist yet, because no preview key exists yet; they are added in the
commit that publishes the first key, and every later change to them is its own commit
with its reason. `verify` prints the fingerprint of the key it used, so a tester
compares that line with the published one — the one anchored place where trust is
decided. The repository connection carries its own authentication (HTTPS); a tester
who wants stronger anchoring takes the fingerprint from a second, independent channel.

## Signing a preview (the custodian)

1. Build the preview image and the firmware variable file the ordinary way, from the
   release line, so the byte-identical build evidence covers what is packaged.
2. Package: `sh tools/preview/package IMAGE VARSFILE OUTDIR <version>` in a scratch
   directory outside the repository. Read the summary lines; note the form chosen.
3. Read the `MANIFEST`: the image's size and SHA-256 against the build's own record,
   every asset present, the version right. This is the review step — the signature
   says "these bytes", and these bytes must be what was meant.
4. Sign, with the key by path:
   `sh tools/preview/sign OUTDIR/MANIFEST /media/.../way-preview-key`. Enter the
   passphrase at the prompt. Check that `MANIFEST.sig` is the only new file.
5. Verify once as a tester would, against the published signers file:
   `sh tools/preview/verify OUTDIR/MANIFEST download-key/preview-signers [OUT]`.
6. Publish `OUTDIR` as the release (below). Keep the scratch until the release is
   confirmed, then delete it.

## Verifying a download (the tester)

With the repository's tool:

```
sh tools/preview/verify MANIFEST download-key/preview-signers
```

or, with no tool of this project, offline, using only `openssh-client`:

```
ssh-keygen -lf download-key/preview.pub          # compare with the published fingerprint
ssh-keygen -Y verify -f download-key/preview-signers -I way-preview -n way-preview \
    -s MANIFEST.sig < MANIFEST
sha256sum <each asset>                           # against the manifest's lines
```

The default form needs nothing further: the verified `.qcow2` boots as it is. The
split form is assembled by `verify`, or by hand with
`cat IMAGE.zst.part* | zstd -d > IMAGE` and the manifest's image record checked
afterwards.

## The layout of a GitHub release

| Asset | What it is |
|---|---|
| `way-preview-<version>.qcow2` | the image, a qcow2 with zstd-compressed clusters; boots as it is |
| `way-preview-<version>-vars.fd` | the firmware variable file for the tester's VM |
| `MANIFEST` | every asset with size and SHA-256, and the image record |
| `MANIFEST.sig` | the detached signature by the preview key |

The split fallback (if an image asset would ever reach the gate) adds
`way-preview-<version>.qcow2.zst.part001`… instead of the single image asset, and the
release text says so. GitHub's limit is 2 GiB **per asset**; the packaging gate keeps
every asset at or below 1.9 GiB, and the measured image (1.29 GiB) fits one asset
with margin. The release text carries: the version and what it is (a preview,
labelled as one that is not to be relied on); the fingerprint of the signing key; the
verify commands; what a tester needs to boot it (a KVM machine, the virtual machine
recipe); where the guide and the security policy are; and the plain statement of the
preview's update story. Nothing in the release text overrides the manifest — sizes
and hashes live there, under the signature.

## Rotation, loss and exposure

- **Rotation on schedule.** Generate the new key away, as above. Add its line to
  `download-key/preview-signers` (both keys verify during the transition), publish
  releases under the new key, and remove the old line in a commit that says why once
  no recent release needs it. Signatures made by the removed key stop verifying —
  that is intended; releases older than the rotation window are re-signed or retired.
- **Exposure.** Remove the exposed key's line from the signers file immediately,
  delete the release assets it signed from every host they are on, publish a new
  release signed by the replacement, and state plainly in the release text what
  happened and from when the new key speaks. This key signs downloads only: exposure
  touches nothing of Secure Boot or the release keys.
- **Loss.** If the custodian loses the key (media failure, loss), the backup holder
  unseals the copy and signs the rotation to a newly generated key. If both copies
  are lost, generate a new key, publish it as a new `preview-signers` in its own
  commit, and state in the release text that downloads signed by the old key can no
  longer be verified (their bytes are still checked by nothing but themselves; a
  tester who needs assurance takes the new release).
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
primary, is a copy plus the same published fingerprint, and `verify` needs no change.

## What this tooling does not do

- No key exists yet, and no key is created, stored or committed by anything here. The
  tests make throwaway keys in scratch at run time, delete them however they end, and
  scan for private-key material that stayed behind.
- Revocation is the removal of a line from the published signers file (and of the
  assets); there is no revocation protocol, no expiry in the signature, and no
  notice to a tester who cached an old signers file beyond the release text and the
  repository history.
- The signature covers the manifest and the manifest covers the assets; the public
  key's authenticity rests on where the tester got it, anchored by the fingerprint.
- The compressed qcow2 asset is checked for structural integrity at packaging
  (`qemu-img check`) and its disk bytes are compared with the input in the host test;
  that a downloaded image boots is proven by the image walks, not by `verify`.
