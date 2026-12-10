# waylinux: the road to the first release

This document organises the work around one aim: **a first release that a person outside the
project can install and rely on.** `PLAN.md` says what the system is and why it is built this
way; this file says what stands between today and that release. `STATUS.md` says where each
goal stands this week.

Two rules hold throughout. A goal or a stage is closed only when its exit condition is *shown
working*, never when it is asserted. And nothing in this document, the repository or the
project board contains personal data, machine details or the details of a weakness that is
not yet fixed.

The same items, with their current state, are on the project board:
<https://github.com/users/NextTokens/projects/4>.

## Where the project stands

The governance work is mature inside virtual machines: the security module, consent, the audit
chain, the decision core, the engine and the model store are merged, hardened and attacked by
five red-team batteries before every kernel change is merged. The installable-system side is
young: a preview for virtual machines exists, nothing has run on real hardware, there is no
update mechanism, and the images are signed with test keys.

The base distribution is Debian 13, the only one supported (decided 2026-11-19, see
`DECISIONS.md`). The tree builds and tests on Debian 13 alone: the test instance, with its package
source pinned by the digest of each signed index, the kernel builder guest, the host tool root,
and the standard, Secure Boot, agentic and release test images with the brand; the earlier base
has left the build, and the base selector and the image builders refuse it. The preview first
assembled on the earlier base is the baseline the build based on Debian is compared against. What
the move still needs is its final verification (stage 1 below, "Everything proved again on the
build based on Debian"): one integration run of every suite, walk and red-team battery on a
recorded commit, and a demonstration of the default build, tests and boots of every supported
variant in a clean Debian 13 virtual machine. No image is offered for download before that
verified build; the hosted checks run in a digest-pinned Debian 13 container and are dormant until
the clean Debian 13 demonstration, when decision 23 activates them.

## Stages

### 0 Public source

The repository is public and anyone with a KVM machine can build the system and run the guest suites.

**Exit condition.** The publish-safety audit is clean and the source is pushed; licence texts and notices are at the root; a security policy with a contact is published; the README serves a reader outside the project; the host-side checks run on every push.

### 1 Alpha: VM preview

A signed image for virtual machines, clearly labelled as a preview that is not to be relied on. This is the shortest honest path to something a person outside the project can install: it needs no hardware and no release keys.

**Exit condition.** A reader who has only the published guide and a machine with KVM can download the image, verify its signature, boot it, complete first boot on the screen, see a governed agent action through the consent card and verify the audit chain; a fresh reviewer who was given nothing but the guide shows it. Every suite and battery passes on the published kernel.

### 2 Beta: on hardware

The system on real machines, tested on each listed machine class. This is the first stage at which anyone could rely on it.

**Exit condition.** On each listed machine class: installation from the published medium, first boot, the acceptance walk, suspend and resume, one update and one rollback, all recorded. No open finding of high severity.

### 3 Release candidate

Release keys, a rebuildable base, an independent review of the candidate and a full red-team rerun.

**Exit condition.** The candidate builds twice to the same bytes from the tagged source and the pinned base; every shipped signature was made through the signing gate with release keys; the independent review's findings are fixed or published as limits; every red-team battery holds on the candidate, on hardware.

### 4 First release

The candidate, published.

**Exit condition.** The candidate is published unchanged with its signatures, notes and bill of materials; the security contact answers; the first stable update has reached an installed machine through the update channel.

### After first release

Work that the first release does not wait for.

## Goals

Each item of work serves one goal. A goal's exit condition is what the first release requires of it.

### Goal 1: the kernel governs agents and models, and holds under attack

The `way` security module decides what an AI agent may do, asks the person for consent through single-use tokens, and records every decision in a tamper-evident audit chain. Models are resources the kernel holds, meters and audits.

Exit condition for the first release:

- Every red-team battery reads HELD on the release kernel.
- No open finding of high severity.
- Every test guest's kernel log is clean under the log judge (any unexplained kernel warning fails the run).
- The published patch series rebuilds the kernel tree exactly from the upstream tarball.

Where it stands: Built and merged: principals and rights, consent tickets and tokens, the audit chain, the decision core, the integer engine and the model store. Five red-team batteries are in routine use, run by hand. The stricter test runner is merged: an unexplained kernel warning fails a run. Since 2026-11-20 the batteries follow one rule: a case that did not run fails its battery; on the earlier base every battery passes under it, with two open cases that are stated limits. On the Debian base the batteries run again in the move's final integration run, which is pending.

### Goal 2: a hardened kernel whose contents can be verified

The product kernel is built from a hardened configuration, and the build proves that the kernel inside each shipped image is the one that was checked. It boots under Secure Boot with signed modules; the boot is measured and can be quoted.

Exit condition for the first release:

- The hardening and product options are verified in the packed and the signed kernel of every release image.
- The Secure Boot walk passes in secure, UEFI and BIOS modes on the release configuration.
- The refusal tests pass (unsigned kernel, unsigned module, altered image).
- Audit records keep their subject and object context under the shipped module order.

Where it stands: The hardening configuration, artifact checks, module order, and audit-context patches are merged, with earlier-base guest Secure Boot walks passing in secure, UEFI, and BIOS modes. On Debian 13, the Secure Boot image builds with its boot chain assembled in the builder guest by Debian's tools. VM-only checks on the frozen Debian Secure Boot engineering image (with a disposable engineering certificate) verified active Secure Boot, kernel integrity lockdown, independent software-TPM PCR 11 matching, live EFI fallback, post-repair boot, and clean stopped journals (`docs/STATUS.md`). The full Debian three-mode walk and refusal suite, signed release audit, final Debian integration run, release keys, and real-hardware testing remain open.

### Goal 3: an installable system that people can use

A person installs the image, answers the first-boot questions and gets a desktop where an agent's request for approval appears on a separate trusted screen that shows the person's private phrase, which applications cannot read. The `ai` command and the Ask Bar work, and agents act only with consent.

Exit condition for the first release:

- The acceptance walk passes on a clean installation, in guests and on real hardware.
- Nothing that exists only for testing ships in the image.
- The open product decisions are closed (which kernels the image carries, the audit daemon, console and log settings).

Where it stands: The base distribution is Debian 13 (decided 2026-11-19), with the earlier-base preview stack kept as the baseline. The standard, Secure Boot, agentic, and release test images build on Debian 13 alone with the WayLinux brand, and first-boot setup runs on the graphical setup screen (with serial-console fallback). In virtual-machine engineering checks, a test-signed Secure Boot installation completed graphical setup, GDM login, trusted-attention phrase recall, consent-card approval and denial, audit verification, and session lock/unlock, and unsigned standard BIOS/GRUB runs verified graphical setup, GDM Wayland login, offline `ai` behaviour, a return boot with persisted setup, and offline blank-disk installation (`docs/STATUS.md`). These checks ran in virtual machines only using a disposable test certificate or unsigned media, with separate coverage per variant. The full Debian integration run across all variants, diagnosis of the earlier display timeout, independent guide-only reader acceptance from a downloadable signed preview, and real-hardware installation remain open.

### Goal 4: AI that ships

The released system does something useful out of the box: a defined set of models with clear licences, delivered as signed packs into the kernel's model store; a provider path for larger models that uses the person's own key; intent routing.

Exit condition for the first release:

- The model set and its licences are decided and documented.
- Signed packs install and verify on an installed system.
- The `ai` path works against a real provider with a key the person supplies, and degrades cleanly with no network.

Where it stands: An owner tested live OpenAI replies from Ask Way and the `ai` command on one engineering VM. Both labelled the result `[AI MODEL/UNVALIDATED]`. The tested provider path works. An inaccurate audit explanation shows why answers about the OS need evidence from the guest. Offline and unconfigured modes have separate guest checks. The model set and licences, signed model packs on installed systems, reference-checked intent routing and local runtime remain open. An offline engineering image answered four fixed English requests about CPU usage, mounted drives, system pressure and the sample service. Separate installed tests covered opt-out and a recorded service failure. On a subsequent engineering image, the optional service explanation previewed the exact question, honored cancellation and reported a missing provider after confirmation. A separate local HTTPS stand-in received the confirmed question and returned a labelled answer. Plans for privileged changes and multi-step deployments or upgrades must show exact scope, require consent and report the observed outcome. The subsequent terminal-assistant engineering image passed five independently selected tasks. Read-only inputs kept their original bytes and approved file changes matched independently expected contents. The reviewer exercised individual approvals, editing, a bounded handover, partial failure, manual takeover and separate verification. The opted-out guest refused action. A separate live HTTPS test through a private model relay returned a proposal for a confirmed synthetic prompt in about eight seconds. The reviewer declined the command. Both guests passed their stopped-kernel-journal checks. The shorter terminal interaction returns supported OS, kernel, CPU, mounted-drive and pressure observations locally. A model request shows its goal and attached evidence, with the exact submission available on request. The default review covers one displayed plan of up to three commands. Each user can instead choose individual review and edit commands. New plans require fresh approval. An installed engineering overlay answered the OS and kernel questions with zero provider requests. A new two-file task matched the expected directory after one plan approval, after switching to individual review, and when reopening with that choice saved. A separate opted-out guest refused local and model requests. Both stopped-kernel checks passed. [Interactive terminal scope](https://github.com/NextTokens/Way-OS/blob/main/docs/STATUS.md#interactive-terminal-assistance) [Implementation stages and acceptance checks](https://github.com/NextTokens/Way-OS/blob/main/docs/STATUS.md#from-an-english-question-to-an-os-operation) [Desktop work and acceptance checks](https://github.com/NextTokens/Way-OS/blob/main/docs/STATUS.md#proposed-ai-work-for-the-desktop)

### Goal 5: release engineering that lets anyone verify a download

Reproducible builds, signed artifacts, a documented key procedure with rotation and revocation, versioning and release notes.

Exit condition for the first release:

- Two independent builds of a release produce identical images.
- Release keys (not test keys) are generated and held by the documented procedure.
- Rotation and revocation are exercised on a release candidate.
- Checksums, signatures and a bill of materials are published with the image.

Where it stands: On Debian 13, the package source is pinned by the digest of each signed index, and signing, rotation, revocation, download packaging, source-companion, and SPDX 2.3 SBOM tools are merged and exercised on engineering media. Same-host two-builder virtual-machine runs reproduced byte-identical Debian 13 disks across all three image variants (frozen test-signed Secure Boot, unsigned standard BIOS/GRUB including a dual-kernel rebuild pair, and package-only agentic builds with zero product boots), alongside offline build-path checks on the pairs noted in `docs/STATUS.md`. Stopped-disk source verification passed on the test-signed split Secure Boot packet, and `tools/sbom.py --image --strict-policy` now verifies installed project-program digests and deterministic SPDX 2.3 inventories on unsigned standard and test-signed Secure Boot disks. Signed disks require a trusted certificate with `--kernel-cert` or the authenticated packet’s firmware file with `--firmware-vars` (`docs/STATUS.md`, `docs/LICENSING.md`). These builds and checks ran on one physical host using virtual-machine engineering disks with disposable certificates, test keys, or unsigned media, with coverage specific to each tested variant. Independent-host builds, final Debian integration, signed preview and source-companion packets for newer remapped builds, source-manifest signing, release keys, versioning, and hosting remain open.

### Goal 6: updates after installation

An installed system can receive a new kernel, new policy, new models or a new image, signed, with a way back.

Exit condition for the first release:

- An update is delivered to an installed test system, verified, applied and rolled back.
- An installed system refuses an update signed with a revoked key.

Where it stands: Nothing exists yet, and the distribution's own updates are switched off in the image. The update model is an owner decision; the work is several waves.

### Goal 7: it runs on real hardware

The system installs and passes its walk on at least one real machine class, with a TPM and Secure Boot.

Exit condition for the first release:

- Installation, the acceptance walk, Secure Boot and a measured-boot quote on a named reference machine.
- A statement of supported hardware.

Where it stands: Everything so far runs in virtual machines, and the product kernel is configured for them; by rule the development machine is never a test target, so a second machine is needed. The accelerator memory work (one copy of a model shared by CPU and GPU) also waits for hardware and is planned for after the first release unless hardware arrives early.

### Goal 8: ready to be public

The repository, this board and the documents are fit for public view.

Exit condition for the first release:

- A publish-safety audit of the files and the whole history is clean: no personal data, secrets or machine details.
- Licence texts and third-party notices are in place.
- The terms of the base distribution (Debian 13) for a derived image are met and documented.
- A security contact and a disclosure policy are published.
- An installation guide, a user guide, the security model with its stated limits and a contribution guide exist.
- Checks run automatically on every change.

Where it stands: The publish-safety audit is done. In the tree: the licence texts and notices, the component table, the provenance inventory with the owner's answers, a licence line on every source file or a listed exception, with its check, the publish check, the history export tools, the security policy text, the known limitations and the security model for outside readers, the contribution terms, and Apache-2.0 interface headers for client programs. Decided 2026-11-19: source first, not urgent; the earlier desktop screenshots leave the tip and the exported history first; the README says what still refers to the earlier base. Done 2026-11-29: the earlier screenshots have left the tip, replaced by captures taken on Debian 13, and the sanitized export, which holds none of them in any commit, is pushed to the project's repository on GitHub (private, and treated as public; `docs/HISTORY.md` says what the export changes and keeps). Open: the role address for security reports, the public name (target: Way-OS, after a name search), and the terms of the brand's artwork.

### Goal 9: independent assurance, and keeping up with upstream

The release is checked by reviewers and tools other than those that wrote it, and the fork keeps up with the upstream kernel.

Exit condition for the first release:

- Every change is reviewed independently of its author before it merges, and the small commits that close a reviewer's last notes are read in a closing review of each wave.
- A full red-team rerun and an independent security review of the release candidate by reviewers who wrote none of it.
- Stable updates of the base kernel are applied by a documented routine.
- Fixes to shared code that are not specific to this project are carried in the patch series, each with its test (decision 21).

Where it stands: Independent review of every change before it merges and the batteries are routine; the small document commits that land between reviews are read afterwards in a closing read (the last on 2026-11-21; its findings are fixed). A workflow for the host checks on every push is in the tree. Its jobs run in a digest-pinned Debian 13 container, and it is dormant until the clean Debian 13 demonstration, when decision 23 activates it and the container's digest is recorded. The source is pushed (2026-11-29) with GitHub Actions switched off on the repository, so it has not run. No review of a whole release candidate and no rebase onto a newer kernel base yet.

## The work, stage by stage

State is Done, In Progress or Todo. "Waits for" names what an item needs besides work.

### 0 Public source

| Item | Goal | State | Waits for |
|---|---|---|---|
| Publish-safety audit of the files and the whole history | 8 | Done |  |
| Machine details out of the tip, with a repeatable check | 8 | Done |  |
| Publish a sanitized history, with a private map to the original | 8 | Done |  |
| Publish the security reviews and the known limitations | 8 | Done |  |
| Provenance inventory of everything carried over from the earlier projects | 8 | Done |  |
| A licence line on every source file, or a listed exception | 8 | Done |  |
| The earlier desktop screenshots: attributed, then out before publication | 8 | Done |  |
| First push of the source to the repository | 8 | Done |  |
| Licence texts, the component boundary and third-party notices | 8 | Done |  |
| README for readers outside the project | 8 | Done |  |
| Contribution guide | 8 | Done |  |
| Interface headers under Apache-2.0 | 8 | Done |  |
| Security policy and private vulnerability reporting | 8 | In Progress | Owner input |
| Checks that run on every push | 9 | In Progress |  |

### 1 Alpha: VM preview

| Item | Goal | State | Waits for |
|---|---|---|---|
| Governance core merged | 1 | Done |  |
| Five red-team batteries in routine use | 1 | Done |  |
| Stricter test runner: an unexplained kernel warning fails the run | 1 | Done |  |
| Final integration run of the current wave | 1 | Done |  |
| Closing review of the current wave | 9 | Done |  |
| Hardened product configuration with a build guard and an artifact check | 2 | Done |  |
| Secure Boot walks pass in secure, UEFI and BIOS modes on the hardened kernel, in guests | 2 | Done |  |
| Audit records keep their context under the shipped module order | 2 | Done |  |
| Test image installs and passes its outside walk in guests | 3 | Done |  |
| Consent prompt on a trusted screen, with kiosk isolation checked live | 3 | Done |  |
| The consent card says clearly who asks and what state it is in | 3 | Done |  |
| Remove the superseded approval dialog from the image | 3 | Done |  |
| Evidence pictures that match the current build | 9 | Done |  |
| A test that did not run is not a pass | 9 | Done |  |
| Kernel builds that do not depend on where the folders are | 5 | Done |  |
| Build the preview image from the signed kernel line | 3 | Done |  |
| First-boot setup on the screen | 3 | Done |  |
| The brand's presentation in the image, with a build-time check | 3 | Done |  |
| This project's kernels only in the preview, with a tested recovery from outside the VM | 3 | Done |  |
| 'AI not configured' as an operating mode, and bring-your-own-key setup | 4 | Done |  |
| Measure the packaged preview image against the hosting limit | 5 | Done |  |
| Recipe for testers' virtual machines | 5 | Done |  |
| Release key hierarchy, signing gate, rotation and revocation tooling | 5 | Done |  |
| The security model and its stated limits | 8 | Done |  |
| State the preview's update story plainly | 6 | Done |  |
| Decided: the system is built from Debian 13 | 8 | Done |  |
| A record of what held on the earlier base, case by case | 9 | Done |  |
| A Debian 13 test instance beside the present one, behind one selector | 3 | Done |  |
| The Debian package source pinned by what it serves | 5 | Done |  |
| The image pipeline on the Debian base | 3 | Done |  |
| Desktop, consent card and the trusted screens on the Debian desktop | 3 | Done |  |
| The earlier base leaves the tree | 9 | Done |  |
| AppArmor loads a profile with a large table when memory is fragmented | 2 | Done |  |
| After a change to the test runner, run every suite that boots another suite's test | 9 | In Progress |  |
| Nothing test-only in a shipped image | 3 | In Progress |  |
| The brand, and compliance with the base distribution's policy | 3 | In Progress |  |
| Preview download-signing key and signed downloads | 5 | In Progress | Owner input |
| Byte-identical builds of both image kinds | 5 | In Progress |  |
| Install-and-use guide for the preview | 8 | In Progress |  |
| Alpha exit: a reader with only the guide completes the walk | 9 | In Progress |  |
| The published root installed fresh from the pinned list | 3 | In Progress |  |
| Every program of ours in the image is compiled in the builder guest | 5 | In Progress |  |
| The brand on the Debian base | 3 | In Progress |  |
| The boot chain on the Debian base | 2 | In Progress |  |
| Source bundle and notices for the image built from Debian | 5 | In Progress |  |
| Everything proved again on the build based on Debian | 9 | In Progress |  |
| The public name, and a trademarks document | 8 | In Progress | Owner input |
| Kernel fixes found while proving the system on Debian | 2 | In Progress |  |
| Run the red-team coverage cases still listed as not run | 1 | Todo |  |
| Who watches the security advisories of the base and the kernel | 9 | Todo | Owner input |

### 2 Beta: on hardware

| Item | Goal | State | Waits for |
|---|---|---|---|
| Choose and obtain the reference machines | 7 | Todo | Hardware |
| Kernel configuration for real hardware | 2 | Todo |  |
| A way onto a real machine | 3 | Todo | Owner decision |
| Disk encryption | 3 | Todo | Owner decision |
| Secure Boot on vendor firmware | 2 | Todo | Owner decision |
| The attention key on real keyboards | 3 | Todo |  |
| Measured boot and quotes on real TPMs | 2 | Todo | Hardware |
| Update mechanism with signatures and rollback | 6 | Todo | Owner decision |
| Key rotation and revocation on installed systems | 6 | Todo |  |
| A signed model pack on an installed system, and intent routing | 4 | Todo | Owner decision |
| Settings, accessibility and seats | 3 | Todo | Owner decision |
| A machine with KVM that runs the guest suites every night | 9 | Todo | Hardware |
| Beta exit: the walk on every listed machine class | 7 | Todo | Hardware |

### 3 Release candidate

| Item | Goal | State | Waits for |
|---|---|---|---|
| Kernel patch sign-off policy | 9 | Done |  |
| Release keys in custody | 5 | Todo | Owner decision |
| A rebuildable base | 5 | Todo |  |
| Versioning, release notes, bill of materials, signed checksums, hosting | 5 | Todo | Owner decision |
| Independent security review of the release candidate | 9 | Todo |  |
| Coverage-guided fuzzing of the kernel interfaces | 9 | Todo |  |
| Full red-team rerun on the candidate, on hardware | 9 | Todo |  |
| Stable updates of the base kernel, and the long-term base | 9 | Todo | Owner decision |
| Complete documentation | 8 | Todo |  |
| Release-candidate exit | 5 | Todo |  |

### 4 First release

| Item | Goal | State | Waits for |
|---|---|---|---|
| Publish the candidate unchanged | 5 | Todo |  |
| First stable update delivered through the update channel | 6 | Todo |  |

### After first release

| Item | Goal | State | Waits for |
|---|---|---|---|
| One copy of a model shared by CPU and GPU | 7 | Todo | Hardware |
| Loadable scheduling policy | 1 | Todo |  |

## What waits for the owner

The decisions the owner has taken are recorded in `DECISIONS.md` and are not asked again.
What is left is of two kinds.

**Facts only the owner can supply:**

- Security policy and private vulnerability reporting (0 Public source).
- Preview download-signing key and signed downloads (1 Alpha: VM preview).
- Who watches the security advisories of the base and the kernel (1 Alpha: VM preview).
- The public name, and a trademarks document (1 Alpha: VM preview).

**Decisions and outside dependencies still ahead:**

- Choose and obtain the reference machines (2 Beta: on hardware; hardware).
- A way onto a real machine (2 Beta: on hardware; owner decision).
- Disk encryption (2 Beta: on hardware; owner decision).
- Secure Boot on vendor firmware (2 Beta: on hardware; owner decision).
- Measured boot and quotes on real TPMs (2 Beta: on hardware; hardware).
- Update mechanism with signatures and rollback (2 Beta: on hardware; owner decision).
- A signed model pack on an installed system, and intent routing (2 Beta: on hardware; owner decision).
- Settings, accessibility and seats (2 Beta: on hardware; owner decision).
- A machine with KVM that runs the guest suites every night (2 Beta: on hardware; hardware).
- Beta exit: the walk on every listed machine class (2 Beta: on hardware; hardware).
- Release keys in custody (3 Release candidate; owner decision).
- Versioning, release notes, bill of materials, signed checksums, hosting (3 Release candidate; owner decision).
- Stable updates of the base kernel, and the long-term base (3 Release candidate; owner decision).
- One copy of a model shared by CPU and GPU (After first release; hardware).

## How this document is kept

The board and this file are written from the same list. When an item's state changes, the list
is changed, the board is brought up to date and this file is regenerated in the same commit as
the change to `STATUS.md`.
