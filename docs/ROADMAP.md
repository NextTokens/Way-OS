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
five red-team batteries before every kernel change is merged. The installable-system side has barely started: the
product kernel is configured for virtual machines, nothing has run on real hardware, there is no
update mechanism, the images are signed with test keys, and the answers of the `ai` path come
from a mock.

## Stages

### 0 Public source

The repository is public and anyone with a KVM machine can build the system and run the guest suites.

**Exit condition.** The publish-safety audit is clean and the source is pushed; licence texts and notices are at the root; a security policy with a contact is published; the README serves a reader outside the project; the host-side checks run on every push.

### 1 Alpha: VM preview

A signed image for virtual machines, clearly labelled as a preview that is not to be relied on. This is the shortest honest path to something a person outside the project can install: it needs no hardware and no release keys.

**Exit condition.** An outside tester, following only the published guide on their own machine with KVM, downloads the image, verifies its signature, boots it, completes first boot on the screen, sees a governed agent action through the consent card and verifies the audit chain. Every suite and battery passes on the published kernel.

### 2 Beta: on hardware

The system on real machines, with a small group of testers. This is the first stage at which anyone could rely on it.

**Exit condition.** On each listed machine class: installation from the published medium, first boot, the acceptance walk, suspend and resume, one update and one rollback, all recorded. No open finding of high severity.

### 3 Release candidate

Release keys, a rebuildable base, an outside review and a full red-team rerun.

**Exit condition.** The candidate builds twice to the same bytes from the tagged source and the pinned base; every shipped signature was made through the signing gate with release keys; the outside review's findings are fixed or published as limits; every red-team battery holds on the candidate, on hardware.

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

Where it stands: Built and merged: principals and rights, consent tickets and tokens, the audit chain, the decision core, the integer engine and the model store. Five red-team batteries are in routine use. A stricter test runner that fails any run with an unexplained kernel warning is merged. The final integration run of the current wave is next.

### Goal 2: a hardened kernel whose contents can be verified

The product kernel is built from a hardened configuration, and the build proves that the kernel inside each shipped image is the one that was checked. It boots under Secure Boot with signed modules; the boot is measured and can be quoted.

Exit condition for the first release:

- The hardening and product options are verified in the packed and the signed kernel of every release image.
- The Secure Boot walk passes in secure, UEFI and BIOS modes on the release configuration.
- The refusal tests pass (unsigned kernel, unsigned module, altered image).
- Audit records keep their subject and object context under the shipped module order.

Where it stands: The hardening configuration and the artifact checks are merged. The Secure Boot walks on the hardened kernel pass in all three modes, with whole audit serials and clean kernel logs under the stricter runner. A fix for audit context under the shipped module order is reviewed and waits for the final integration run of the current wave.

### Goal 3: an installable system that people can use

A person installs the image, answers the first-boot questions and gets a desktop where an agent's request for approval appears on a separate trusted screen that shows the person's private phrase, which applications cannot read. The `ai` command and the Ask Bar work, and agents act only with consent.

Exit condition for the first release:

- The acceptance walk passes on a clean installation, in guests and on real hardware.
- Nothing that exists only for testing ships in the image.
- The open product decisions are closed (which kernels the image carries, the audit daemon, console and log settings).

Where it stands: The test image builds reproducibly and passes its outside walk in guests: three boots, the consent prompt, kiosk isolation and the power-off confirmation. It has not yet been tried on real hardware. Decided 2026-11-18: the preview carries the WayLinux brand and this project's kernels only; a root built from a pinned package list, the brand and the boot path are being built.

### Goal 4: AI that ships

The released system does something useful out of the box: a defined set of models with clear licences, delivered as signed packs into the kernel's model store; a provider path for larger models that uses the person's own key; intent routing.

Exit condition for the first release:

- The model set and its licences are decided and documented.
- Signed packs install and verify on an installed system.
- The `ai` path works against a real provider with a key the person supplies, and degrades cleanly with no network.

Where it stands: The model store, the engine and the broker exist and are tested with test models; answers in today's images come from a mock. Decided 2026-11-18: with no provider or key the system is explicitly in an 'AI not configured' mode, with a secure bring-your-own-key setup; this is a mode and cuts no AI work. That mode and setup are being built. The model set and the reference encoder for intent routing are still to come.

### Goal 5: release engineering that lets anyone verify a download

Reproducible builds, signed artifacts, a documented key procedure with rotation and revocation, versioning and release notes.

Exit condition for the first release:

- Two independent builds of a release produce identical images.
- Release keys (not test keys) are generated and held by the documented procedure.
- Rotation and revocation are exercised on a release candidate.
- Checksums, signatures and a bill of materials are published with the image.

Where it stands: The reproducibility comparison and the path scans exist and pass for both image kinds. Signing, re-signing, rotation and revocation tooling exists and is tested with test keys.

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
- The base distribution's terms for a derived image are settled.
- A security contact and a disclosure policy are published.
- An installation guide, a user guide, the security model with its stated limits and a contribution guide exist.
- Checks run automatically on every change.

Where it stands: The publish-safety audit is done: no secrets or personal data, a machine-specific detail to remove. Decided 2026-11-18: a sanitized history is published with a private map to the original, the reviews and known limitations are published, the licence split is drawn by component, and the project does the provenance and distribution-policy work itself. The README states the licence split; licence files and policies are not yet added.

### Goal 9: independent assurance, and keeping up with upstream

The release is checked by reviewers and tools other than those that wrote it, and the fork keeps up with the upstream kernel.

Exit condition for the first release:

- Every change is reviewed independently of its author before it merges, and the small commits that close a reviewer's last notes are read in a closing review of each wave.
- A full red-team rerun and an outside security review on the release candidate.
- Stable updates of the base kernel are applied by a documented routine.
- Fixes that are not specific to this project are sent upstream.

Where it stands: Independent review and five red-team batteries are in routine use. Two general audit fixes are candidates for upstream. There has been no outside review yet.

## The work, stage by stage

State is Done, In Progress or Todo. "Waits for" names what an item needs besides work.

### 0 Public source

| Item | Goal | State | Waits for |
|---|---|---|---|
| Publish-safety audit of the files and the whole history | 8 | Done |  |
| Machine details out of the tip, with a repeatable check | 8 | In Progress |  |
| Publish a sanitized history, with a private map to the original | 8 | In Progress |  |
| Publish the security reviews and the known limitations | 8 | In Progress |  |
| Provenance inventory of everything carried over from the earlier projects | 8 | In Progress |  |
| A licence line on every source file | 8 | In Progress |  |
| Attribution for the test-guest screenshots | 8 | In Progress |  |
| Licence texts, the component boundary and third-party notices | 8 | In Progress |  |
| Security policy and private vulnerability reporting | 8 | In Progress | Owner input |
| First push of the source to the repository | 8 | Todo |  |
| README for readers outside the project | 8 | Todo |  |
| Contribution guide | 8 | Todo |  |
| Checks that run on every push | 9 | Todo |  |

### 1 Alpha: VM preview

| Item | Goal | State | Waits for |
|---|---|---|---|
| Governance core merged | 1 | Done |  |
| Five red-team batteries in routine use | 1 | Done |  |
| Stricter test runner: an unexplained kernel warning fails the run | 1 | Done |  |
| Final integration run of the current wave | 1 | Done |  |
| Hardened product configuration with a build guard and an artifact check | 2 | Done |  |
| Secure Boot walks pass in secure, UEFI and BIOS modes on the hardened kernel, in guests | 2 | Done |  |
| Audit records keep their context under the shipped module order | 2 | Done |  |
| Test image installs and passes its outside walk in guests | 3 | Done |  |
| Consent prompt on a trusted screen, with kiosk isolation checked live | 3 | Done |  |
| Measure the packaged preview image against the hosting limit | 5 | Done |  |
| Byte-identical builds of both image kinds | 5 | Done |  |
| Release key hierarchy, signing gate, rotation and revocation tooling | 5 | Done |  |
| Closing review of the current wave | 9 | In Progress |  |
| Evidence pictures that match the current build | 9 | In Progress |  |
| Kernel builds that do not depend on where the folders are | 5 | In Progress |  |
| The WayLinux brand, and compliance with the base distribution's policy | 3 | In Progress |  |
| WayLinux presentation in the image, with a build-time check | 3 | In Progress |  |
| WayLinux-only kernels in the preview, with a tested recovery from outside the VM | 3 | In Progress |  |
| 'AI not configured' as an operating mode, and bring-your-own-key setup | 4 | In Progress |  |
| Preview download-signing key and signed downloads | 5 | In Progress | Owner input |
| Run the red-team coverage cases still listed as not run | 1 | Todo |  |
| The consent card says clearly who asks and what state it is in | 3 | Todo |  |
| Remove the superseded approval dialog from the image | 3 | Todo |  |
| A test that did not run is not a pass | 9 | Todo |  |
| After a change to the test runner, run every suite that boots another suite's test | 9 | Todo |  |
| Build the preview image from the signed kernel line | 3 | Todo |  |
| Nothing test-only in a shipped image | 3 | Todo |  |
| First-boot setup on the screen | 3 | Todo |  |
| Recipe for testers' virtual machines | 5 | Todo |  |
| Install-and-use guide for the preview | 8 | Todo |  |
| The security model and its stated limits | 8 | Todo |  |
| State the preview's update story plainly | 6 | Todo |  |
| Alpha exit: an outside tester completes the walk from the guide alone | 9 | Todo |  |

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
| Release keys in custody | 5 | Todo | Owner decision |
| A rebuildable base | 5 | Todo |  |
| Versioning, release notes, bill of materials, signed checksums, hosting | 5 | Todo | Owner decision |
| Outside security review | 9 | Todo | Owner decision |
| Coverage-guided fuzzing of the kernel interfaces | 9 | Todo |  |
| Full red-team rerun on the candidate, on hardware | 9 | Todo |  |
| Stable updates of the base kernel, and the long-term base | 9 | Todo | Owner decision |
| Send general fixes upstream | 9 | Todo | Owner decision |
| Sign-offs on the kernel patch series | 9 | Todo | Owner input |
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
- Sign-offs on the kernel patch series (3 Release candidate).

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
- Outside security review (3 Release candidate; owner decision).
- Stable updates of the base kernel, and the long-term base (3 Release candidate; owner decision).
- Send general fixes upstream (3 Release candidate; owner decision).
- One copy of a model shared by CPU and GPU (After first release; hardware).

## How this document is kept

The board and this file are written from the same list. When an item's state changes, the list
is changed, the board is brought up to date and this file is regenerated in the same commit as
the change to `STATUS.md`.
