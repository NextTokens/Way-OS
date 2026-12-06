# W22 Debian companion proof

## Historical single-group integration image

The standard Debian preview was built from outer commit
`0408d37d6c2a487388ff48e693e8c5170280af4e`. The image copy matched the
frozen input's SHA-256 before use. The image and source manifests were signed
with the throwaway Ed25519 test key
(`SHA256:MoiJSkcYIiBHL9AcYpivlA+TICe7V8wSx/zsNjDy88s`).

| Object | SHA-256 |
|---|---|
| Built `way-test.qcow2` | `2fe203edcb221c1fded86e87d6b259336149729b0f1cb490dc825b8969b90851` |
| Signed image `MANIFEST` | `dd666fcf99ee4bfe807fe3ccb2a71784f40f788a9a4c2ccc9fb8ce84ff4c4ac7` |
| `MANIFEST.sig` | `552105a694e2eb6ccdac944befffe1d34245fd48bf4777d40505c0723fdf03a2` |
| Signed `SOURCES-MANIFEST` | `be16361a62370592fba05583343ecda09f9f956762e2c1c81bdd4ed837be839a` |
| `SOURCES-MANIFEST.sig` | `fa89ffb599185d607e02aee80036457322d6807683a35ebbde8f54f5ae2cf7fe` |
| `SOURCES-INDEX.tsv` | `712b526beaa24e87a7f425413b3739cf28aeb448a0e54755f31e3f94a63b8a4e` |
| `notices.tar.zst` | `187b77baf41975b073cf255d46038b3a0b9cb65f22712ff1cb521f6373847f71` |
| Debian source shard | `f060c8bbea117e4e1971b6f8a07581c66a31a60235cba516810144ba8c06fe0c` |
| Kernel source asset | `3ccab45a2b889af9732f194c82b18e9b445ef278c0ee1e366a788f1cc9596806` |
| Project source asset | `02dfe467ceca76dee4fdba16e5e348df4472bb8418c83cc9ac8ec98e529c7b8e` |
| SPDX 2.3 SBOM | `e36b04e43b1b639811f9845d637b96bbbd5cba59bc4b3edcab3097d167b972b0` |

The offline bundle held five signed assets and 915 notices. Its source closure
covered 812 installed packages and 549 source pairs. It was made with the
offline recipe below, using this image, its rebuilt notices, and this commit.
The following host verification returned **PASS**, including the shipped
`/usr/share/doc/waylinux/THIRD-PARTY-NOTICES.tsv` and its R4 notice rows:

```sh
epoch=$(git show -s --format=%ct 0408d37d)
sh tools/preview/verify-sources --image MANIFEST --disk way-test.qcow2 SOURCES-MANIFEST SIGNERS
toolroot_python tools/sbom.py generate --image way-test.qcow2 --source-index SOURCES-INDEX.tsv --strict-policy --epoch "$epoch" --output sbom.json
toolroot_python tools/sbom.py verify --image way-test.qcow2 --source-index SOURCES-INDEX.tsv --strict-policy --epoch "$epoch" --output sbom.json
```

`tools/sbom.py generate` and `tools/sbom.py verify` passed with `--strict-policy`
and the signed source index. A second generation with the same image, index,
and commit epoch was byte identical. The following controls used this image or
metadata extracted from it:

| Refusal control | Finding |
|---|---|
| Change one byte in a copy of the qcow2 | `R7 preview image asset` |
| Remove `copyright/libaa1`, re-hash the notices asset and re-sign the source manifest | `R4 copyright notice` |
| Change `libaa1`'s binary version in the source index, re-hash it and re-sign the source manifest | `R3 source closure index` |
| Remove `/usr/lib/way-w1/agentd` from the image-derived guest-built record | `guest-built record lacks programs required by image policy: /usr/lib/way-w1/agentd` |

The last control tests the SBOM's image-derived record and policy closure; it
does not claim to modify the qcow2. No guest was booted for this proof.

## Earlier image and builder repair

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

The earlier SBOM generate and verify commands passed. A second generation from the same
inputs matched byte for byte. The earlier full source command failed at `R4 in-image
index`: the built image has no
`/usr/share/doc/waylinux/THIRD-PARTY-NOTICES.tsv`. That earlier run did **not**
give a full source PASS. The integration image above
ships that index and passed the full verifier.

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
The full `--disk` PASS required one ordinary Debian image build containing the
new file, followed by a fresh companion bundle and signed manifests for that
image. The integration image above supplied them. A stage-only payload is a builder input, not a qcow2 accepted by
`verify-sources --disk`.

The earlier single-group host fixture supplied `SOURCES-INDEX.tsv`, a
914-member `notices.tar.zst` and an installed-package record derived from
the image's dpkg status. The integration image above later produced 915
notices. The three earlier fixture inputs were committed under
`tests/way-sources/pins/` and checked by digest. It also pins the image's
`preview.list`, `own.list`, archive pins, and boot-package record. It calls the
verifier's own `notice_index` with the pinned notice bytes, so a missing source
row or a changed package or archive input fails in the host suite:

```sh
toolroot_python tests/way-sources/pinned_notice_check.py
```

Those earlier inputs gave 67 source-only pairs, including the guest-built rustc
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

## Current two-group source companion

The preview package includes a disk image and an enrolled OVMF variable store. Debian
supplies the firmware in the `ovmf` package, built from `edk2` version `2025.02-8+deb13u1`
at the pinned snapshot. Including the variable store adds `edk2` to the source companion.
It does not add a binary package to the guest. The notice index has 812 installed and 68
source-only rows. The source index records the three Debian source files for this
companion. The earlier full-disk result above applies to the single-group image it used.

`tests/way-sources/pinned_notice_check.py` checks the source index and the exact notice
members against the tracked image inputs. Its host fixture,
`pins/notices-canonical.tar.xz`, contains 916 regular files. These comprise 812 installed
package notices, 68 source-only notices, 26 common licences and 10 project files. The
embedded project index must equal the index installed by the image builder. Member names
are sorted and each entry has mode `0644`, zero time, zero numeric ownership and empty
owner names.

| Object | SHA-256 |
| --- | --- |
| XZ fixture, 591,868 bytes | `40d4a9aedd2f2641e1d52d91222ad7557de57a0b6105a07a859263dc7486ae27` |
| Canonical tar, 11,581,440 bytes | `3b1509d415e286e93001372359543c9c2e848f58df34c131f319756120e6b6cb` |
| `edk2` copyright notice | `a7540ec9d19d4160e863b0582161572853d5732610b8b16166f4913e9fda7d33` |

Run the host check with `python3 -B tests/way-sources/pinned_notice_check.py`. To review a
refresh against a signed bundle, use `--refresh BUNDLE ROOT.tar.gz SIGNERS --dry-run`.
Normal refresh requires the image and bundle to contain the computed notice index. The
explicit `--bootstrap-previous-index` option handles migration from the previous index
only when both embedded copies exactly match the tracked previous index, installed records
are unchanged and source-only rows differ. The test fixture has its own XZ framing. Actual
signed source bundles keep their `notices.tar.zst` asset.

These host checks validate the notice closure. A full-disk result for a newly built
two-group release requires the corresponding disk and signed source bundle from that
build.
