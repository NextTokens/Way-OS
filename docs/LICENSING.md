# Licensing by component and ownership

This table records the project's stated terms and the boundaries visible in the source. It is not a finding that every imported asset is cleared for redistribution. Read [the provenance inventory](PROVENANCE.md) before treating an imported value, model, or port as cleared. An SPDX line describes the terms asserted for that file; it does not by itself prove ownership of its inputs.

| Component or path | Licence or terms | Ownership and basis |
|---|---|---|
| Linux base and this project's contributions exported by `kernel/series/` | Kernel as a whole GPL-2.0-only; contributions GPL-2.0-compatible. Each added file's own SPDX line stands, including `GPL-2.0-only WITH Linux-syscall-note` for exported headers that use it. | Linux has its upstream contributors; the project contributes its patches. The series carries code and design from the earlier trees as described in `PROVENANCE.md`. |
| `kernel/bpf/sched/` programs and loader | GPL-2.0-only, as their existing SPDX lines say. | The scheduler experiment is project code with a fair-vtime queue adapted from Linux `tools/sched_ext/scx_simple.bpf.c`. Its original upstream source says `GPL-2.0` and has three 2022 copyright lines, all retained in `scx_way.bpf.c`. The scorer values came from `$WAYOS_OLD_TREE`. |
| Project code built together with kernel source files: the four `hosttests/` packages (`Cargo.toml`, `build.rs`, `src/`, `tests/`; not their `run.sh`), the test module `tests/way-decide/guest/decide_probe.c`, the test scheduler `tests/way-sched/scx_broken.bpf.c` and its loader, and the red-team host check `tests/way-redteam/host/long_model.rs` | GPL-2.0-only. | Each is compiled into one program with GPL-2.0-only kernel files, so it is not separate code: the packages' build scripts include `security/way/consent/`, `drivers/way/{decide,engine,store}/` sources by `#[path]`, and the module and BPF program build against the kernel tree. All of it is this project's own code. The package's library also holds the scorer data copied from `$WAYOS_OLD_TREE` (`old_data.rs`, `old.rs`) and tests adapted from `$WAYOS2_TREE`; their grant is the owner's answer to OQ1, and all carried material rests on the owner's attestation OQ2, both given on 2026-11-19 and recorded in `PROVENANCE.md`. `tests/way-redteam/host/long_model.rs` compiles the engine's `fixed.rs`, `format.rs` and `infer.rs`. |
| `kernel/configs/`, `kernel/variants.conf`, and kernel build fragments | GPL-2.0-compatible project configuration text, except where a file states other terms. | Project-authored settings for its Linux build; they do not alter the licence of the kernel base. Fifteen of these fragments carry no licence line yet: they are GPL-2.0-compatible project configuration text and get their line at the next change that rebuilds every kernel (their bytes key the build stamp; see the exceptions below). |
| The interface headers of the services: `services/gate/wayagent.h` (the gate), `services/consent/agentd_consent.h` and `services/consent/consent_card.h` (the consent plane), `services/broker/protocol.h` (the broker) | Apache-2.0, as their SPDX lines say (decision 12 of `docs/DECISIONS.md`). | The owner's own work: `wayagent.h` and the `WAYLLM_*` part of `protocol.h` from `$WAYOS_OLD_TREE`'s Apache-2.0 interface headers (notice in `NOTICE`), the consent headers from that tree's GPL-3.0-or-later `userland/lib/` (100% and 84% copies, `PROVENANCE.md`), the rest written here. Which parts are interface and which are not: the section below. |
| The independent client `tests/way-interface/client/` | Apache-2.0. | Project test code that stands for a program under another licence: it includes only the interface headers and system headers (the test checks this). |
| `services/`, `desktop/`, `tools/`, `image/`, tests under `tests/`, and the `hosttests/*/run.sh` runners | GPL-3.0-or-later for separate project-owned code where eligible; individual SPDX lines control. | Programs that run beside the kernel: they reach it through system calls, and guest test programs include only its UAPI headers, which carry `Linux-syscall-note`. Project user-space code, some of which ports code, rules, or data from `$WAYOS_OLD_TREE` and `$WAYOS2_TREE`. Their origin evidence and the owner's answers on ownership are in `PROVENANCE.md`. Three files hold portions of `$WAYOS_OLD_TREE`'s Apache-2.0 interface headers; their notice is in `NOTICE`: two of them are now interface headers (row above); `services/compat/way_audit.h` is not and stays GPL-3.0-or-later. |
| `brand/`: the brand's scripts (`brand.py`, `svg.py`, `marker.py`) and splash script (`plymouth/waylinux.script.in`); its artwork and marks (the drawings `src/*.svg.in` and what is rendered from them: logo, wordmark, wallpaper, the splash's picture), its choices (`brand.conf`), and the two packages `brand.py` builds from them (`waylinux-brand`, `waylinux-base-files`) | The scripts and the splash script: GPL-3.0-or-later, as their SPDX lines say. The artwork, the marks, `brand.conf` and the `waylinux-brand` package's statement of their terms: `LicenseRef-waylinux-brand-proposed`, a placeholder whose text (`LICENSES/other/LicenseRef-waylinux-brand-proposed`) says the terms are not settled and, until the owner confirms, all rights are reserved; the proposal it names (CC BY-SA 4.0 for the wallpaper and decorative artwork, the logo and wordmark reserved under the trademark policy) grants nothing yet, and no CC licence text is in `LICENSES/`. The `waylinux-base-files` package (the identity files): GPL-3.0-or-later. | The project's own work: original geometry and letters drawn as strokes, so no font and no other mark is in them. The name and the mark are the working brand (decision 13 in `DECISIONS.md`); their trademark policy `docs/TRADEMARKS.md` is a draft. |
| The image's package lists `image/packages/*.list` (`preview.list`, `own.list`, `held.list`, `refused.list`) | GPL-3.0-or-later, as their lines say. | Project-authored lists of package names that the image's package step resolves against a pinned archive snapshot. The packages they name keep their own licences (the row "Distribution packages" below). |
| The preview's kernel and recovery tools `tools/preview-kernels.py` and `tools/preview-recover.py` | GPL-3.0-or-later, as their lines say. | Project-owned host programs that read a disk image's partitions and boot files; they run no kernel code and include no kernel file. |
| Project-authored documents, including `docs/` and Markdown files | GPL-3.0-or-later for project-authored text, subject to quoted or embedded third-party material. | Documentation maintained by the project. An external licence or attribution in a document remains effective. |
| Evidence PNGs under `tests/way-agentic/evidence/debian13/`, `tests/way-desktop/evidence/debian13/`, `tests/way-image/evidence/debian13/`, and `tests/way-prompt/evidence/debian13/` | No repository-wide GPL grant for artwork shown inside captures. | The project made guest screenshots on the *Debian* 13 base; the guest shows the brand's proposed artwork (the `brand/` row) and desktop artwork. These are evidence of a test guest, without endorsement. See `PROVENANCE.md` before republication. |
| `models/small/*.waym`, `models/small/*.wayv`, and copied scorer data in `hosttests/way-engine/src/old_data.rs` and `old.rs` | The copied data is in a GPL-2.0-only package (row above); the model and vector files, which cannot carry a line, are generated by that package from it and embedded by `hosttests/way-decide` tests, and take the same terms. Both rest on the owner's answers to OQ1 and OQ2 (2026-11-19, `PROVENANCE.md`). | The copied weights, scenarios, labels and scores were generated in `$WAYOS_OLD_TREE` by the owner's own fixed-seed generators from written rules (the telemetry weights and cases were written by hand); no outside data or pretrained weight went in. Evidence in `PROVENANCE.md`. |
| `LICENSES/` | The exact published licence and exception texts, unmodified; and one text of the project's own, `other/LicenseRef-waylinux-brand-proposed`, which is no licence: it says the brand artwork's terms are not settled (the `brand/` row). | Copyright and permission statements of the published texts belong to their licensors, not this project. |
| Distribution packages, GNOME components, and downloaded build tools | Their own licences and notices, never relicensed here. | They are external components of build inputs or guest images, not project-owned source in this repository. The image inventory is separate from this source inventory. |

This table does not decide whether any particular user-space component and the kernel form one work. That depends on the design and applicable law, not on a path name or this table.

## Interface and implementation

Agents and model providers written by others may talk to the services without being GPL-licensed (decision 12): what they must compile against is Apache-2.0, and the services themselves stay GPL-3.0-or-later. A file is interface only when it defines what crosses the wire; a function is never interface because a header declares it, only the frames, numbers and names a client sends and reads are.

- **Interface (Apache-2.0):** `services/gate/wayagent.h` (the gate's endpoint, wire version, request and reply types, status codes, risk classes and frames); `services/consent/agentd_consent.h` (the consent plane's endpoint, message numbers, frames, states and limits); `services/consent/consent_card.h` (the card text the plane shows, and its formatter and parser, which are inline in the header and so part of it); `services/broker/protocol.h` (the broker's endpoint names, request and response frames, version and typed errors). Each includes only C library headers, except that `consent_card.h` also includes `agentd_consent.h`, listed before it.
- **Implementation, whatever header declares it:** `way_ask_error`, `way_ask_valid`, `way_ask_response_valid` and `way_ask_call`, declared at the end of `protocol.h`, are implemented in `services/broker/protocol.c` (GPL-3.0-or-later) and are not interface; a client writes its own call. The transport is not a header either: an `AF_UNIX` `SOCK_SEQPACKET` socket `<endpoint>.sock` in `$WAY_RUNTIME_DIR`, one request and one reply per connection, at most one attached descriptor (`docs/interfaces/way-services.md`). `services/compat/way_ipc.h` only declares the project's own helpers for that transport, implemented in `way_ipc.c`; relabelling it would free no client, so it stays GPL-3.0-or-later. So do `services/compat/way_audit.h` (it declares the audit emitter of `way_audit_kernel.c` and `way_audit_file.c`; nothing outside the services speaks it), `services/gate/verb_registry.h` and `wayagent_setup.h` (the gate's own tables and setup reading), the plane's other headers (`agentd_consent_fsm.h`, `consent_audit.h`, `consent_done_retry.h`, `consent_plane.h`, `prompt_rules.h`) and `services/broker/provider.h` (adapters inside the broker: a model provider is reached over HTTP and includes nothing of the project's).
- **The kernel's side:** a client that needs a consent ticket or token from the kernel uses its user-space headers (`include/uapi/linux/way*.h`, GPL-2.0-only WITH Linux-syscall-note, which already lets any program use them). No interface header copies a definition from them; some numbers agree (the 16-byte token, the verb bound), which is the same wire, not copied text.
- **The wire version.** `wayagent.h` and `agentd_consent.h` describe by default the wire the shipping services speak: gate wire version 2, whose DISPATCH carries the requester's consent ticket in `_pad[0]` and whose CONSENT_POLL carries the kernel's token, and consent RAISE number 31. Until this change they described it only when the internal `WAY_KERNEL` flag was set, so a client built from the headers alone spoke version 1 and was refused by the shipping gate. The host stand-in builds (`services/Makefile` without `BACKEND=kernel`, `tests/way-services/`, and `services/agentic/build.sh` in its `plain` and `san` modes), which have no kernel tickets, define `WAY_STANDIN_WIRE` and keep version 1 and RAISE 25. No product binary changed (the binaries built from the files `image/build.sh` and `image/ask-build.sh` use, and the agentic service as `services/agentic/build.sh kernel` builds it, are byte-identical before and after).
- **What the licence choice carries.** Apache-2.0 grants each user of these headers a patent licence from their contributors (its section 3), with termination for one who sues over them. Decision 12 chose Apache-2.0 and its text does not speak of patents; whether that grant matters to the owner is the owner's question. Apache-2.0 is not compatible with GPL-2.0-only, so a GPL-2.0-only file never includes an interface header, directly or through another header: `tests/way-tools/spdx_check.py` fails the tree if one does.
- **The proof:** `tests/way-interface/run.sh` (host: the broker as shipped, and the stand-in plane and gate) and `tests/way-interface/guest.sh` (one instance: the gate as shipped) build the independent client `tests/way-interface/client/` from these four headers alone, check that nothing else of the project was read or linked, and have it served; the same client built for the old default wire is refused by the shipping gate.

## Licence-text sources

The copies below were taken without network access and are unmodified. SHA-256 is recorded so the exact texts can be checked:

| Repository file | Authoritative local source | SHA-256 |
|---|---|---|
| `LICENSES/preferred/GPL-2.0` | local Linux kernel tree, `LICENSES/preferred/GPL-2.0` | `8780e78a1a737e127f25a65f6d95269bffd36158dc261114de7859b490bfc5aa` |
| `LICENSES/preferred/GPL-3.0` | operating system's `/usr/share/common-licenses/GPL-3` | `3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986` |
| `LICENSES/exceptions/Linux-syscall-note` | local Linux kernel tree, `LICENSES/exceptions/Linux-syscall-note` | `8e378ab93586eb55135d3bc119cce787f7324f48394777d00c34fa3d0be3303f` |
| `LICENSES/other/Apache-2.0` | operating system's `/usr/share/common-licenses/Apache-2.0` | `cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30` |

## Notices and limits

The offline image SBOM tool is `tools/sbom.py`. It writes SPDX 2.3 JSON from the image's
`var/lib/dpkg/status`, `etc/way/distribution-packages`, `etc/way/image-manifest`,
`etc/way/archive-snapshot`, and `etc/way/guest-built`. Staged project programs named
by the image manifest and programs recorded as built in the guest are both included.
Guest-built entries resolve to their exact absolute installed path, including
same-named programs installed at distinct paths such as `/usr/lib/way-image/way-ai-setup`
and `/usr/local/bin/way-ai-setup`. Staged manifest entries resolve through the policy's
`built` and `path` fields and the build recipes' documented installed locations
(`bin/way-agent-run` at `/usr/lib/way-w1/way-agent-run`, `prompt/pam_way_rights.so` at
`/usr/lib/security/pam_way_rights.so`, and historical `bin/way-desktop-presenter` at
`/usr/lib/way-w1/way-desktop-presenter`).
The kernel is a separate `linux` package, with its release, source commit, and
GPL-2.0-only licence. Its `/usr/lib/modules/<release>/` subtree is a `linux-modules`
subpackage of the same release; individual module files and their hashes are not
enumerated. In `--image` mode, `generate` and `verify` extract the root and boot
partitions once without mounting, check that the modules subtree exists, and hash
every represented guest-built and staged project program at its installed regular-file
path (up to 256 MiB per file, without following symlinks). Missing, symlink,
oversized, unmapped staged, or mismatched-SHA-256 programs are refused with a bounded
diagnostic on both default and `--strict-policy` runs.

On unsigned images (where `etc/way/image-manifest` has no `image=secureboot`),
`/boot/vmlinuz-<release>` must match the manifest's `kernel/bzImage` SHA-256 byte for
byte, `SPDXRef-Project-Kernel` records that checksum, and signed-kernel verification
flags are refused. On signed Secure Boot images (`image=secureboot` in
`etc/way/image-manifest`), `--image` mode requires an explicit caller-supplied public
verification input (`--kernel-cert` for a public X.509 PEM certificate or bundle,
refusing private keys, and/or `--firmware-vars` for an enrolled OVMF variable store
`vars.fd` with `SecureBootEnable=1`, `db` certificates, and `dbx` revocations). Using
`tools/release/signatures.py`, it verifies the PE layout, PE CheckSum, zero
certificate-table padding, and a single valid Authenticode signature trusted by the
supplied input (and not revoked in `dbx`), then strips the signature to bind the
underlying unsigned bytes strictly to `etc/way/image-manifest`'s `kernel/bzImage`
SHA-256. Missing, untrusted, revoked, multi-signed, unsigned, or mismatched kernels
are refused. On a verified signed disk, `SPDXRef-Project-Kernel`'s `checksums` holds
the installed signed `/boot/vmlinuz-<release>` SHA-256, and its `sourceInfo`
separately records the bound unsigned build `kernel/bzImage` SHA-256, the PE
Authenticode SHA-256, and the verified sole PE signer certificate DER SHA-256 (noting
whether it matches `etc/way/image-manifest`'s `secureboot/project.crt` or is an
external re-signed signer). This check binds `/boot/vmlinuz-<release>` and does not
replace `tools/release/audit.py` or `tools/preview-kernels.py` for EFI partition, UKI,
bootloader, or module signature audits.
The separate `kernel/bpf/sched/` scheduler experiment is not a preview component:
the image build stages no scheduler binary from that path.
The document DESCRIBES one preview-image package, which CONTAINS every component;
the kernel package also CONTAINS the modules subpackage. The image package includes
the qcow2 SHA-256 when `--image` is used. The namespace hashes the inventory, so
changing only `SOURCE_DATE_EPOCH` changes only `creationInfo.created`.
For inventories created before the installed-path correction, use the original tool
revision to reproduce the historical checksum. Generate a fresh inventory to verify
the corrected paths with the current tool.
`--metadata-dir` names an
extracted root with those five metadata files and does not read installed program
binaries or `/boot/vmlinuz-<release>` (and refuses `--kernel-cert` and
`--firmware-vars`); `--image`
reads an existing standalone qcow2 through the image checker's read-only disk reader.
The manifest's staged build names and `image/programs.policy` establish which
policy programs must appear in `guest-built`, even on the default path. Agentic
programs are required when their rows appear in the image records or, in `--image`
mode, when agentic program files or `/etc/way/agentic-manifest` are present on disk.
`--strict-policy`
also refuses guest-built paths outside that expected set. Historical previews can
be inventoried when this policy still describes their shipped program set.
Pass `--source-index` with a source bundle's `SOURCES-INDEX.tsv` to include exact Debian
source archive references and check each external package version against that index.
The pinned `tools/instance/debian/archive-pins` snapshot and signed index digests
must match the image's sealed records.
The sealed record also identifies which installed packages were built by this project,
so older preview images can be inventoried against their own build state.
Use `SOURCE_DATE_EPOCH=<epoch> python3 -I -B tools/sbom.py generate --metadata-dir ROOT
--source-index SOURCES-INDEX.tsv --output sbom.json` for metadata-only inventories,
`SOURCE_DATE_EPOCH=<epoch> python3 -I -B tools/sbom.py generate --image DISK.qcow2
--source-index SOURCES-INDEX.tsv --strict-policy --output sbom.json` for unsigned
images. Substitute `verify` for `generate` to check an existing inventory.

**Secure Boot downloads.** Follow the VM guide to check the OpenSSH download-key
fingerprint against the independently published fingerprint and run
`sh tools/preview/verify` on the signed manifest and its assets. The verified packet
supplies the image and the enrolled `way-preview-<version>-vars.fd` file. This
firmware file contains the X.509 certificate used to verify the installed kernel.
The OpenSSH key authenticates the download manifest. [VM verification guide](preview-vm.md)

From the repository root, start with the verified disk, the original firmware file
from that packet and the companion's `SOURCES-INDEX.tsv`. Replace the example
filenames with their paths. Set `SOURCE_DATE_EPOCH` to the desired creation time
in Unix seconds. To reproduce an existing inventory, use its original creation time.
With the project's prepared Debian tool root, run the following commands.
[Tool root setup](preview-recovery.md#what-you-need)

```sh
WL=$(pwd -P)
. "$WL/tools/toolroot-select.sh"
toolroot_select || exit 1
for action in generate verify
do
    toolroot_python --site tools/sbom.py "$action" \
        --epoch "${SOURCE_DATE_EPOCH:?set the inventory creation time in Unix seconds}" \
        --image DISK.qcow2 --firmware-vars way-preview-VERSION-vars.fd \
        --source-index SOURCES-INDEX.tsv --strict-policy --output sbom.json || exit 1
done
```

On Debian with `python3-cryptography` and `python3-virt-firmware` installed, the
same arguments work with `python3 -I -B tools/sbom.py`. A publisher can separately
supply a trusted public X.509 PEM certificate for `--kernel-cert`. The download
packet and source companion omit that standalone PEM. The PEM route requires
`python3-cryptography`. Unsigned and metadata-only inventories use the standard
library for these checks. A metadata-only inventory records the manifest's build
checksum. The signed disk inventory records the installed signed kernel checksum.
Both commands work offline.

For Debian packages the SBOM records `NOASSERTION` for the licence because this tree does
not assign a licence to each package; its `sourceInfo` points to the image's Debian
copyright notice, pinned source index when supplied, and snapshot. The brand package is
also `NOASSERTION`: its proposed LicenseRef is explicitly not a grant. Project-built
user-space programs and the identity package use the GPL-3.0-or-later inventory row above.
The SBOM tool reads those project licence identifiers from this table and notes the
broker's Apache-2.0 interface header in the affected program entries. The aggregate
image package has `NOASSERTION`, since the components have different terms.

The Debian image installs the tracked `image/debian/THIRD-PARTY-NOTICES.tsv` at
`/usr/share/doc/waylinux/THIRD-PARTY-NOTICES.tsv`. It indexes the copyright file and
digest for each installed package and the source-only notices needed by the pinned
source closure. The full source verifier checks those rows against the image, the
notice bundle, and the tracked index in its signed project-source archive.

- Preserve every existing SPDX and copyright line in the kernel patches and source. `kernel/bpf/sched/scx_way.bpf.c` carries the three copyright lines from the pinned upstream Linux `tools/sched_ext/scx_simple.bpf.c` alongside its GPL-2.0-only SPDX line. The two public upstream addresses are allowed by exact digest and reason in the publish check; they are attribution, not project contact addresses.
- The earlier trees are recorded by the variables `$WAYOS_OLD_TREE` and `$WAYOS2_TREE`. Both state GPL-3.0-or-later for their first-party code (`$WAYOS_OLD_TREE` in its `LICENSE` and `REUSE.toml`, with Apache-2.0 for its public interface headers; `$WAYOS2_TREE` in its `README.md`, `LICENSE` and workspace manifest). Their histories, the authorship of every carried path and the two owner questions (the GPL-2.0-only grant OQ1 and the attestation OQ2) and the owner's answers of 2026-11-19 are in `PROVENANCE.md`.
- The evidence screenshots depict a test guest and may contain distribution and GNOME marks and artwork. No endorsement is claimed. Replace or clear the depicted art before publishing those images as project artwork.
- `tests/way-tools/spdx_check.py` counts as source every tracked file whose name ends in a program, build, workflow, style, unit, agent-format, schema or kernel-configuration suffix, every `Makefile*`, the cloud-init seed files (`user-data`, `meta-data`, `network-config`, `vendor-data`), and every file whose first line starts with `#!`; it reads a file's first 30 lines. At this tip that is 974 tracked source files, 959 of them labelled. A missing header is a failing host check; every exception is exact-path, reasoned here, and listed in the checker. Two rules more fail the check (host cases in `tests/way-tools/spdx_check_test.py`): every licence and exception identifier used, on a file's licence line or on a line a kernel patch adds, has its text under `LICENSES/`; and no GPL-2.0-only file takes in an Apache-2.0 file (decision 12) or a GPL-3.0 file (the two GPL versions do not mix), directly or through other files. Licence lines are read as SPDX expressions (`AND`, `OR`, `WITH`, parentheses; a malformed one fails). Includes are C `#include` as the preprocessor reads them, the includes of the files a kernel patch adds, and Rust `include!` forms and `#[path]`, resolved as the compiler would as far as this tree tells; an include it cannot resolve fails, except an angle include of a system or kernel header that is not in this tree, an upstream kernel file a patch's file includes, and seven exact, reasoned entries in the checker (the hosttests' generated `#[path]` modules of kernel sources and two generated BPF skeletons). It does not look for code copied between files of different licences.
- Exceptions (15): the kernel configuration fragments `image/kernel.config`, `image/secureboot/kernel.config` and the thirteen unlabelled ones under `kernel/configs/` (`instance`, `way-audit-test`, `way-audit-vtpm`, `way-auditquote-delay`, `way-consent-test`, `way-consent`, `way-dev`, `way-engine`, `way-hook`, `way-lsm-test`, `way-lsm`, `way-store`, `way-w1`). Their bytes are an input of `tools/kernel-variant.sh`'s build stamp, so adding a comment line would force every unit's kernel outputs to rebuild; they are GPL-2.0-compatible project configuration text by the table above and get their `GPL-2.0-only` line with the next change that rebuilds anyway, when the checker's entry is removed (it fails once a listed file is labelled).
- `LICENSES/` follows the Linux kernel's layout (`preferred/`, `exceptions/`, unmodified texts; `other/` holds the Apache-2.0 text, which the kernel files only for dual licensing, and the brand's placeholder text under its identifier's name), not the layout REUSE tools expect (`LICENSES/<SPDX-ID>.txt`); no REUSE compliance is claimed from it.
