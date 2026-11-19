# Known limitations

Written for a person deciding whether to try this system today. It says what the system does
**not** protect and what it does **not yet** claim, in the project's own words, with the file
each statement comes from. Every statement below is traceable to a tracked document or test;
where a limit is also a goal being worked on, the goal of `docs/ROADMAP.md` is named. What is
*not* here is a way to exploit anything: where a fix is still being written, this document
says only that, and the details are published when the fix is merged.

The short version: everything is proven in virtual machines, the images are signed with test
keys, there is no update mechanism, the AI answers come from a mock, and the kernel module
governs agent principals only — what a supervisor does not confine, and what the interface
documents leave to other layers, is not protected by the kernel here.

## What runs only in virtual machines

- **Nothing has run on real hardware.** Every claim the project makes was shown in QEMU/KVM
  guests, and the product kernel is configured for virtual machines; by rule the development
  machine is never a test target.
  *Why:* no second machine yet. *Lift:* the reference machines of goal 7.
  *Roadmap:* goal 7. *Traced to:* `README.md` ("Status"), `docs/ROADMAP.md` (goal 7, "Where
  it stands").

- **The trusted input chord is implemented on the guest's virtual keyboard only.** The
  attention chord (Ctrl+Alt+F10) is reserved in the QEMU virtio keyboard's receive path; a
  machine with other physical keyboard models needs a reviewed receive-path implementation
  for that driver before the claim applies there. Guest root and the VM's controller remain
  trusted or out of scope of this boundary.
  *Why:* the receive path is driver work, and only the virtio model is reviewed. *Lift:* goal
  7's hardware work.
  *Roadmap:* goals 3 and 7. *Traced to:* `docs/interfaces/way-sak.md`.

- **The TPM evidence is not a hardware trust claim.** The audit tests and walks run against
  a TPM emulator inside the guest or a software TPM; the owner of the VM can replace
  firmware, TPM state and disk, so a passing test says nothing about a physical machine's
  TPM.
  *Why:* no hardware TPM has been available to the project. *Lift:* measured boot and quotes
  on real TPMs (goal 7, and goal 2's exit conditions).
  *Roadmap:* goals 2 and 7. *Traced to:* `docs/interfaces/way-auditlog.md` ("Limits that
  remain"), `docs/interfaces/way-release.md` ("What a real release still needs").

## Keys and updates

- **Everything is signed with test keys.** Signing, rotation and revocation tooling exists
  and is tested, but with keys the tools make themselves; there are no release keys, no
  custody, no key ceremony, and the release tooling's custody steps (offline root, separate
  holders) are described and nowhere performed.
  *Why:* release engineering waits on the owner's key decisions. *Lift:* goal 5's exit
  conditions (release keys held by the documented procedure).
  *Roadmap:* goal 5. *Traced to:* `docs/STATUS.md` (goal 5; work package W6),
  `docs/interfaces/way-release.md` ("What a real release still needs").

- **There is no update mechanism.** An installed system cannot receive a new kernel, policy
  or image, and the distribution's own updates are switched off in the test image (that
  masking is for deterministic, network-free tests, not a deployment policy).
  *Why:* the update model is an owner decision and the work is several waves. *Lift:* goal 6.
  *Roadmap:* goal 6. *Traced to:* `docs/ROADMAP.md` (goal 6, "Where it stands"),
  `docs/interfaces/way-image.md` ("Measurements and limits").

- **The test image's boot path still accepts the distribution's signed components, and the
  root filesystem is not authenticated.** The re-signed shim still accepts the vendor's
  signed bootloader and kernel, which the image also ships, and Secure Boot covers the boot
  chain but not the root filesystem: no dm-verity or equivalent protects it, the user-space
  verifier in it, or the boot enrolment file.
  *Why:* closing the vendor-trust boot path needs the project's own loader accepted by a
  third party or its own platform keys. *Lift:* goals 2 and 5.
  *Roadmap:* goals 2 and 5. *Traced to:* `docs/interfaces/way-release.md` ("What a real
  release still needs").

- **Nothing distributes a revocation to verifiers.** A verifier trusts the certificates in
  its keys folder; there is no revocation list the release publishes for the approval
  certificate or the subkeys, and the sealed model-store keyring cannot take a replacement
  certificate.
  *Why:* revocation distribution is release-engineering work not yet built. *Lift:* goal 5
  (rotation and revocation exercised on a release candidate) and goal 6 (rotation on
  installed systems).
  *Roadmap:* goals 5 and 6. *Traced to:* `docs/interfaces/way-release.md` ("What a real
  release still needs").

## The kernel module's stated boundaries

- **The module governs agent principals only.** A task that is not an agent is never refused
  by it, also when its target is an agent: a supervisor can trace and stop its agents. Within
  one principal everything is allowed.
  *Why:* the design separates the supervisor from the governed agent; the module is one
  layer of it. *Lift:* this is a boundary, not a defect — the supervisor's confinement
  (Landlock, control groups, capability and right drops) carries the rest, and goal 1's
  enforcement matrix grows only where a red-team pass shows a route.
  *Roadmap:* goal 1. *Traced to:* `docs/interfaces/way-lsm.md` ("What an agent is refused").

- **It does not label files and does not look at the network.** File access, device nodes,
  raw and packet sockets, netfilter and traffic control are left to file permissions,
  Landlock and namespaces, on purpose: an agent that keeps network capabilities in the
  host's network namespace can read other principals' traffic, and an agent with
  `CAP_DAC_OVERRIDE` and no Landlock domain reads root-only files; nothing else in the
  kernel layer stops it.
  *Why:* a design decision — the supervisor sets up the confinement before `exec`. *Lift:*
  the launcher's confinement is mandatory in the shipped images; the matrix itself stays as
  the interface document states it.
  *Roadmap:* goal 1. *Traced to:* `docs/interfaces/way-lsm.md` ("Left to file permissions,
  Landlock and namespaces").

- **Some operations are deliberately not mediated.** Changing another task's scheduling,
  priority or limits, `reboot(2)` and the other power commands, starting an already-loaded
  kexec image, mounting, and kernel keyrings of the same uid are not covered, by decision or
  not yet.
  *Why:* each is named with its reason in the interface document. *Lift:* each route is a
  candidate for the enforcement matrix when a review takes it up.
  *Roadmap:* goal 1. *Traced to:* `docs/interfaces/way-lsm.md` ("Not covered, by decision or
  not yet").

- **What an agent held before it was minted, or is handed afterwards by a willing non-agent,
  is the minter's and the hander's responsibility.** Retained descriptors and mappings —
  the interface document lists the kinds — are not examined at use unless that list names a
  check for them; a non-agent that opens a file or serves data for an agent acts with its
  own credentials.
  *Why:* the boundary is at minting and at the checked operations; a supervisor that hands
  an agent its own powers defeats any layer. *Lift:* the use-time checks grow per route, as
  the fanotify and perf reads already did.
  *Roadmap:* goal 1. *Traced to:* `docs/interfaces/way-lsm.md` ("Left to file permissions,
  Landlock and namespaces", the retained-objects rows), `docs/review/redteam3.md` (the
  pre-mint connector group, "documented pre-mint descriptor boundary").

## Consent and the trusted screen

- **The kernel checks the ticket; a privileged presenter draws the card.** Arming delay,
  noun confirmation, session binding, nomination, display isolation and input protection are
  the presenter's job — there is no in-kernel screen or keyboard path — and execution needs
  a trusted executor: REDEEM is the boundary, so whatever service holds the redeem right
  must be worthy of it.
  *Why:* Linux never lets kernel code take the screen from a running compositor, and the
  executor is user space by design. *Lift:* the presenter and executor are confined
  privileged services, tested as such; their trust is stated, not hidden.
  *Roadmap:* goal 1. *Traced to:* `docs/interfaces/way-consent.md` ("Presenter, executor and
  service seam").

- **A look-alike after the trusted screen closes is not prevented.** The closing notice is
  advice: a desktop program can still draw an imitation, and a person can be misled into
  typing a password or a new phrase into it. The private phrase is the check, and it depends
  on the person comparing it. The project records this phrase-harvest limit as open by
  design: the notice and the phrase guide the person, and cannot prevent the typing.
  *Why:* the limit is the person, not the screen; the phrase exists precisely because of
  it. *Lift:* user guidance, and any future unforgeable indicator is an open design
  question.
  *Roadmap:* goal 3. *Traced to:* `docs/interfaces/way-sak.md`, `docs/interfaces/way-prompt.md`
  (both open with this limit), `tests/way-redteam5/README.md` ("remains OPEN by design").

- **The prompt is a single-seat implementation with a fixed account mapping.** General
  multiuser routing, concurrent seats and user authentication remain supervisor work; the
  current binding of requester to desktop account is trusted configuration, and
  accessibility in the privileged prompt is disabled, so an accessible trusted-input design
  is still needed.
  *Why:* one seat was built and tested first. *Lift:* goal 3's seats and accessibility
  work.
  *Roadmap:* goal 3. *Traced to:* `docs/interfaces/way-prompt.md` ("Acceptance and limits"),
  `docs/interfaces/way-image.md` ("Measurements and limits").

- **A card's availability is not guaranteed.** Requester withdrawal, expiry or loss of the
  return session can deny or cancel a card. The shown-card slot is shared by turns so no
  presenter can park on it, but the waiting places and the ticket table are still bounded:
  users acting together can fill them for a minute and delay another user's ticket.
  *Why:* bounded tables are part of the consent design, and the alternative (unbounded
  queues) has its own failures. *Lift:* the bounds are stated in the interface document and
  can be revisited with evidence.
  *Roadmap:* goal 1. *Traced to:* `docs/interfaces/way-prompt.md` ("Acceptance and limits"),
  `docs/interfaces/way-consent.md` ("One card, shared by turns").

## The audit chain

- **The anchor protects the past, not the future.** Kernel code can stop recording; root can
  destroy the anchor's value for the rest of a boot (loudly, and it cannot make a false
  history verify); there is no remote proof — the verifier runs on the machine it checks —
  and the TPM path is not authenticated against an interposer in the development
  configuration.
  *Why:* no audit mechanism inside the kernel survives kernel compromise; these are the
  anchor's stated limits. *Lift:* signed quotes and remote attestation are the direction;
  today they exist as local TPM quotes.
  *Roadmap:* goal 2. *Traced to:* `docs/interfaces/way-audit.md` ("What the anchor proves,
  and its limits").

- **With audit-only quotes, a permissive boot can rewrite history and obtain fresh quotes
  that verify.** Pinning the key alone does not prove which kernel extended the audit
  register; an independently enrolled boot-chain digest is required to constrain that, which
  is why the release policy is to verify with enrolled measurements.
  *Why:* a quote proves what signed it, not what booted. *Lift:* the enrolment policy for
  releases (already implemented and tested) and measured boot on real TPMs.
  *Roadmap:* goal 2. *Traced to:* `docs/interfaces/way-auditlog.md` ("Limits that remain"),
  `docs/STATUS.md` (the wave-12 note on the audit-only replay gap).

- **Retention is bounded and availability is not guaranteed.** The in-kernel ring holds 4096
  records; a rate-bounded flood can push history out of it, and what has left the ring is
  gone unless the collector kept it. Root can stop the collector, delete the archive or deny
  disk space; a power loss can lose an uncounted previous-boot tail; there is no log
  rotation or capacity management — operators must provision storage.
  *Why:* a local-only log cannot survive its own machine's owner; copies or remote
  collection remain needed for availability. *Lift:* collection and archival practices, and
  any remote-collection work is after the first release.
  *Roadmap:* goal 2. *Traced to:* `docs/interfaces/way-audit.md` ("What the anchor proves,
  and its limits"), `docs/interfaces/way-auditlog.md` ("Limits that remain").

## AI answers

- **Today's answers come from a mock.** The `ai` command and the Ask Bar answer from the
  built-in mock provider; no remote or paid provider has been contacted, and the model set
  and the provider are open owner decisions.
  *Why:* a real provider key is an owner decision. *Lift:* goal 4 (the provider path with
  the person's own key).
  *Roadmap:* goal 4. *Traced to:* `README.md` ("What it is not yet"), `docs/STATUS.md`
  (goal 4), `docs/interfaces/way-ask.md` ("Tests, guest integration and omitted parts").

- **The in-kernel small model is advice, never a permit.** No benefit over the rule is
  claimed; all four decision schemas run in shadow authority, and the one live call site
  (the out-of-memory victim choice) records shadow decisions without being able to change
  the kernel's action.
  *Why:* the gate is measured benefit against a strong default, and no site has shown one
  yet. *Lift:* goal 1's later work, with evidence.
  *Roadmap:* goal 1. *Traced to:* `docs/interfaces/way-decide.md` ("Contract"),
  `docs/interfaces/way-hook.md` ("Decision and safety").

- **The loadable scheduler scorer measured worse than the default; nothing ships.** The
  experimental `sched_ext` scheduler lost badly on wake-up latency against Linux's default;
  it is not loaded on a real system and remains an experiment.
  *Why:* the project's own gate — a scorer must beat the default on a recorded workload —
  was not met. *Lift:* work after the first release.
  *Roadmap:* goal 1 (after first release). *Traced to:* `docs/STATUS.md` (work package W4),
  `docs/interfaces/way-sched.md`.

- **Not every agent verb has a handler.** Of the fifteen verbs carried from the earlier
  project, ten have Linux handlers and five are refused explicitly with reasons
  (`fs.write`, `fs.mkdir`, `proc.kill`, `audit.read`, `llm.chat`).
  *Why:* those five have no safe Linux-side execution path yet. *Lift:* handlers are added
  with their own tests as the installable system grows.
  *Roadmap:* goals 1 and 3. *Traced to:* `docs/STATUS.md` (the agentic work-package note).

## The test evidence, and what it does not cover

- **The batteries are finite samples.** No claim of general memory safety, real-time
  response, universal fairness, or every rolling audit-rate window is made: the scheduling
  and race cases are finite samples, and the decision probes check finite input patterns
  against a host reference, not every possible value.
  *Why:* finite runs cannot show more. *Lift:* coverage-guided fuzzing of the kernel
  interfaces is planned at the release-candidate stage.
  *Roadmap:* goals 1 and 9. *Traced to:* `tests/way-redteam4/README.md` ("Limits"),
  `docs/review/redteam3.md` ("Still untested after the fifth leg").

- **Cases that did not run show nothing either way.** Each review record and battery README
  names the cases that had not run on the kernel variant used (`NOTRUN` lines and the
  "still untested" lists); those are coverage gaps, not findings, and the project treats
  them as open questions to run, never as passes.
  *Why:* kernel variants differ in what they build; a case the variant cannot run is
  honestly labelled. *Lift:* the roadmap item that runs the coverage cases still listed as
  not run.
  *Roadmap:* goals 1 and 9. *Traced to:* `docs/review/redteam.md` (the wave-12 correction),
  `docs/review/redteam3.md` ("Still untested" sections), `tests/way-redteam/README.md`,
  `docs/STATUS.md` (the wave-12 list of cases that stay `NOTRUN` on today's variants).

- **The debug kernel cannot carry KASAN on the current toolchain.** With this GCC, KASAN
  would silently drop the kernel's Rust support and with it the governance core; the debug
  evidence is lockdep, UBSAN and the atomic-sleep checkers, not KASAN.
  *Why:* a toolchain gap, not a choice: a clang tool root is what unlocks it. *Lift:* a
  toolchain change, recorded as a toolchain need of the project.
  *Roadmap:* goal 9. *Traced to:* `docs/review/redteam.md` ("The debug kernel"),
  `tests/way-redteam/README.md`.

- **No review from outside the project has happened yet.** Every change is reviewed
  independently of its author and five red-team batteries run routinely, but all inside the
  project; the outside security review is a release-candidate item.
  *Why:* the project's assurance so far is internal by construction. *Lift:* goal 9's
  outside review on the release candidate.
  *Roadmap:* goal 9. *Traced to:* `docs/ROADMAP.md` (goal 9, "Where it stands").

The public record of the security reviews, and what it omits, is indexed in
`docs/review/README.md`. To report a weakness, see `SECURITY.md`.
