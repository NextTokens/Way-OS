# W22 Debian companion proof: staged fix, new image needed

The standard Debian preview was built from outer commit
`90a4831f6cb5f7f81a91afc73f20f1fa2672d588`. The image and source
manifests were signed with a throwaway Ed25519 test key
(`SHA256:MoiJSkcYIiBHL9AcYpivlA+TICe7V8wSx/zsNjDy88s`). No release key was used.

| Object | SHA-256 |
|---|---|
| Built `way-test.qcow2` | `b611be855c6d5b0d0bcc592b9d76350ba1eb8483faf031d014bfc5f56ac78a25` |
| Signed image `MANIFEST` | `d5f4e3cb501473bda012f798c18af7cab449c3fe640e9afee8c072170eef8486` |
| Signed `SOURCES-MANIFEST` | `dd7735b6cdb1d230973fc461deda12afa130b158c42e10d17cd66bf8d9fb3694` |
| `SOURCES-MANIFEST.sig` | `16c35e9fbbdba2341599054143a569fd806ed34ba75d0b8e89baa7898178348b` |
| `SOURCES-INDEX.tsv` | `712b526beaa24e87a7f425413b3739cf28aeb448a0e54755f31e3f94a63b8a4e` |
| SPDX 2.3 SBOM | `cf134a9576cd37dfa287725399aa1b7a5457887a9b7df52871285660ca756c1d` |

The source manifest seals the exact bundle members, including one Debian source
shard, the kernel source and project
export, and 914 notices to 812 installed packages and 549 source pairs. Its
three pinned InRelease SHA-256 values are `0584fba32e13e0ab8285fb16c27adea1ec03a73669c18702821094fd6ca86675`
(Debian), `871ca324ca5e0d5e848fafbd9be0b6ff245563ef2362f685d15ccefc55a0a294`
(updates), and `619dd69e766c1f8ea8dd5bb1741154960804a8b9849b021e14c8fd1c6af269ab`
(security). The offline cache held all 1,741 required source files. The
project tool root supplied Python 3.13.5 and zstd 1.5.7; repeating bundle
generation with those tools produced the same manifest bytes.

With the offline inputs and signed assets staged by their names, the relevant
commands were (`INRELEASE`, `SOURCE-CACHE`, and `BINARY-INDEXES` denote the
pinned index and source caches):

```sh
WL=$PWD; . ./env.sh; . ./tools/toolroot-select.sh; toolroot_select
epoch=$(git show -s --format=%ct 90a4831f)
toolroot_python tools/bundle-sources.py --full --image-disk way-test.qcow2 --root-tar ROOT.tar.gz --inrelease-dir INRELEASE --cache SOURCE-CACHE --binary-index-dir BINARY-INDEXES --output BUNDLE --project-archive PROJECT.tar --kernel-tar LINUX.tar.xz --notices-tar NOTICES.tar --image-manifest MANIFEST --outer-commit 90a4831f6cb5f7f81a91afc73f20f1fa2672d588 --epoch "$epoch"
sh tools/preview/verify-sources --image MANIFEST --disk way-test.qcow2 SOURCES-MANIFEST SIGNERS
toolroot_python tools/sbom.py generate --image way-test.qcow2 --source-index SOURCES-INDEX.tsv --strict-policy --epoch "$epoch" --output sbom.json
toolroot_python tools/sbom.py verify --image way-test.qcow2 --source-index SOURCES-INDEX.tsv --strict-policy --epoch "$epoch" --output sbom.json
```

The SBOM generate and verify commands passed. A second generation from the same
inputs matched byte for byte. The full source command failed at `R4 in-image
index`: the built image has no
`/usr/share/doc/waylinux/THIRD-PARTY-NOTICES.tsv`. This proof does **not**
claim a full source PASS. A new image that ships that index is needed; the
verifier's requirement was retained.

| Refusal control on a copy of these inputs | Finding |
|---|---|
| Change one qcow2 byte | `R7 preview image asset` |
| Remove `copyright/libaa1` from notices, update and sign the source manifest | `R4 copyright notice` |
| Change `libaa1`'s version in `SOURCES-INDEX.tsv`, update and sign the source manifest | `R3 source closure index` |
| Remove `/usr/lib/way-w1/agentd` from image-derived guest-built metadata | SBOM names the missing program in `guest-built record lacks programs required by image policy` |

The last control checks the SBOM's record/policy closure; it does not assert
that a modified qcow2 lacking the binary was verified.

## Builder repair

The earlier image predates the builder's notice installation. The tracked
`image/debian/THIRD-PARTY-NOTICES.tsv` has SHA-256
`54332bd0835671da6d38b7d56cd1f58398613da64d41a88e04ecc0df05be394b`.
Its 880 lines contain a header, 812 installed-package rows, and 67 source-only
rows from the pinned closure. The Debian builder stages these exact bytes and installs them at the
path named above. The staging check refuses a missing or changed copy. The
staging comparison reads the outer commit named by the payload manifest's blob
(`git show <outer_commit>:...`), so a
dirty working-tree copy cannot stand in for committed bytes. The
source verifier compares the installed bytes to the tracked file's digest in
the signed project archive and the copy in the signed notices tar, then checks
every row against the package and notice records.

Two `image/build.sh --stage-only` runs at the same outer commit used the same
copied guest-built kernel. Their payload diff has one added file, the notice
index. The only changed existing files are `root.sh` (the builder-only install
step) and `manifest` (which seals the added file). No other staged input
changed. The host commands were:

```sh
WL_KERNEL_OUT=KERNEL_OUT WL_KERNEL_SRC=KERNEL_SRC WL_IMAGE_SCRATCH=STAGE WL_IMAGE_OUT=STAGE/out sh image/build.sh --stage-only
python3 -I -B image/packages/check.py --payload STAGE/builder
python3 -I -B tests/way-image/shipguard_test.py
```

The new stage passed its package check; the shipment-guard fixture self-test
passed separately and did not inspect the staged payload. The earlier stage fails the staging
check with `the tracked notice index is not staged`. The old signed disk still
fails `R4 in-image index` as expected.
The full `--disk` PASS requires one ordinary Debian image build containing the
new file, followed by a fresh companion bundle and signed manifests for that
image. A stage-only payload is a builder input, not a qcow2 accepted by
`verify-sources --disk`.

The host notice check uses the exact pinned `SOURCES-INDEX.tsv` and
`notices.tar.zst` from this bundle, plus an installed-package record derived
from the image's dpkg status. These three inputs are committed under
`tests/way-sources/pins/` and checked by digest. It also pins the image's
`preview.list`, `own.list`, archive pins, and boot-package record. It calls the
verifier's own `notice_index` with the pinned notice bytes, so a missing source
row or a changed package or archive input fails in the host suite:

```sh
toolroot_python tests/way-sources/pinned_notice_check.py
```

The pinned inputs give 67 source-only pairs, including the guest-built rustc
source `1.85.1+dfsg1-1+deb13u1`. The earlier index omitted that row and failed
`R4 notice index set`; the corrected index passes this host check. A changed
package list or archive pin requires a fresh offline bundle and fixture update.
The host check also regenerates the brand and base-files copyright text from
the current `brand/brand.conf` and `brand.copyright_text`, including the image
version. An identity or licence edit fails with a named refresh instruction.
After a package-list, archive-pin, or brand change, build a fresh offline bundle
and image root tar, then refresh the tracked fixtures in one command:

```sh
toolroot_python tests/way-sources/pinned_notice_check.py --refresh BUNDLE ROOT.tar.gz SIGNERS
```

`SIGNERS` is the allowed-signers file for the throwaway preview key whose
fingerprint is recorded above. The command first uses
`tools/preview/verify-sources` to verify the source manifest's signature in
the `way-preview` namespace and the source index asset. It then verifies all
bundle asset digests and archive pins, derives the
installed package record and notice rows from the image root and bundle,
updates the fixture members and their digest pins, and prints changed digests.
Review the changed files and the notice digest in `tools/publish-freeze.txt`
when the compressed notices member changes; the normal host check must pass
before committing the refresh. `--dry-run` prints the changes without writing.
