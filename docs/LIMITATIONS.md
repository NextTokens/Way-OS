# Known limitations

Written for a person deciding whether to try this system today. It says what the system does
**not** protect and what it does **not yet** claim, in the project's own words, with the file
each statement comes from. Every statement below is traceable to a tracked document or test;
where a limit is also a goal being worked on, the goal of `docs/ROADMAP.md` is named. What is
*not* here is a way to exploit anything: where a fix is still being written, this document
says only that, and the details are published when the fix is merged.

The short version: everything is proven in virtual machines, the images are signed with test
keys, there is no update mechanism, no real AI provider has been tried (product builds hold no
mock, and until the owner configures a provider the system says AI is not configured), and the
kernel module governs agent principals only — what a supervisor does not confine, and what the interface
documents leave to other layers, is not protected by the kernel here. And the system rests
on trusted components (distribution root, the supervisor and launcher, the prompt account,
the login manager): their compromise is outside the threat model, by design.

## What runs only in virtual machines

- **Nothing has run on real hardware.** Every claim the project makes was shown in QEMU/KVM
  guests, and the product kernel is configured for virtual machines; by rule the development
  machine is never a test target.
  *Why:* no second machine yet. *Lift:* the reference machines of goal 7.
  *Roadmap:* goal 7. *Traced to:* `README.md` ("What it is not yet"), `docs/ROADMAP.md`
  (goal 7, "Where it stands").

- **The trusted input chord is implemented on the guest's virtual keyboard only.** The
  attention chord (Ctrl+Alt+F10) is reserved in the QEMU virtio keyboard's receive path; a
  machine with other physical keyboard models needs a reviewed receive-path implementation
  for that driver before the claim applies there. Guest root, the VM's controller and a
  compromised virtual input driver remain trusted or out of scope of this boundary.
  *Why:* the receive path is driver work, and only the virtio model is reviewed. *Lift:* goal
  7's hardware work.
  *Roadmap:* goals 3 and 7. *Traced to:* `docs/interfaces/way-sak.md`, `docs/STATUS.md`
  (work package W5: "the guarantee covers the virtio keyboard only").

- **The TPM evidence is not a hardware trust claim.** The audit tests and walks run against
  a TPM emulator inside the guest or a software TPM; the owner of the VM can replace
  firmware, TPM state and disk, so a passing test says nothing about a physical machine's
  TPM — the software TPM is evidence for these tests, not an anchor against that owner.
  *Why:* no hardware TPM has been available to the project. *Lift:* measured boot and quotes
  on real TPMs (goal 7, and goal 2's exit conditions).
  *Roadmap:* goals 2 and 7. *Traced to:* `docs/interfaces/way-auditlog.md` ("Limits that
  remain"), `docs/interfaces/way-release.md` ("What a real release still needs"),
  `docs/interfaces/way-secureboot.md` (final section).

## What the system trusts

- **The system does not defend against its own trusted components.** The governance design
  assumes these are not compromised: the agent gate and the supervisor together with
  distribution root (compromise of them is outside the agent threat model); the prompt
  account, distribution root, the login manager (logind), PID 1 and the VM controller; and
  for the model store, root before provisioning and sealing (it can add its own trust anchor
  or seal an empty ring and prevent service; after sealing, root can still deny service by
  removing keys, damaging files or stopping users — and removing a signer does not revoke a
  model snapshot already registered). Root compromise, physical devices controlled by an
  attacker, GPU or device vulnerabilities, and a privileged service leaking descriptors are
  not solved by the trusted screen.
  *Why:* the kernel governs agents; these components set up, carry and draw the governance,
  and no layer inside a machine defends against the machine's own root. *Lift:* each trusted
  component is confined and audited where the design allows; that is where hardening lands.
  *Roadmap:* goals 1, 2 and 3. *Traced to:* `docs/interfaces/way-w1.md` ("Remaining
  boundaries"), `docs/interfaces/way-seats.md` ("...remain trusted as described in
  way-prompt.md"), `docs/interfaces/way-prompt.md` ("Acceptance and limits"),
  `docs/interfaces/way-store.md` ("Threat boundary").

- **An attacker able to replace the boot kernel, load arbitrary privileged kernel code or
  write kernel memory is outside the model store's protection.** Deploying the store needs
  a trusted boot chain and those capabilities restricted; the agents' module and BPF
  refusals do not restrict ordinary root that way.
  *Why:* the store seals trust and verifies what it loads; it cannot defend against the
  kernel it runs in. *Lift:* the boot-trust work of goals 2 and 7.
  *Roadmap:* goals 2 and 7. *Traced to:* `docs/interfaces/way-store.md` ("Threat
  boundary").

- **The model-use right outlives a root-started transition to a non-root user.** The PAM
  login hook drops it from ordinary login sessions, but on an installed image every process
  that root starts at a non-root uid without a login session and without a launcher that
  drops it — the distribution's own services with `User=` among them — keeps it. Such a
  process can read the bytes of any live model (models are signed, immutable and readable
  by every holder by design) and create buffers charged to itself; it cannot register,
  load or replace a model.
  *Why:* a right the kernel holds is dropped by the paths that start processes, and only
  they know who should not keep it. *Lift:* launchers that drop it; stated by the store's
  document as the design.
  *Roadmap:* goals 1 and 3. *Traced to:* `docs/interfaces/way-store.md` (the MODEL_USE
  paragraph).

- **An unconfined process of the desktop user is outside the agent threat model.** It can
  reach the session and accessibility buses and the compositor's input interfaces under
  their own policy, change user desktop settings and install user extensions; protection
  against ordinary windows is not protection against malicious shell extensions or a
  compromised compositor. Agents must always enter through the confined launcher; an agent
  started as an ordinary desktop process loses the guarantee.
  *Why:* the threat model governs agents, not the user's own desktop; the launcher is where
  confinement is set up. *Lift:* the confined launcher is the only supported way to start an
  agent; making the kernel layer carry more of it is goal 1's work.
  *Roadmap:* goals 1 and 3. *Traced to:* `docs/interfaces/way-desktop.md` ("Trust boundary
  and input injection").

- **Trusted distribution root remains an event authority for the agent triggers.** The
  trigger and runbook system accepts events from trusted root as authoritative; this does
  not authenticate a root-authored event against a malicious root.
  *Why:* root is already the service and session administrator. *Lift:* outside the threat
  model by design, as above.
  *Roadmap:* goal 1. *Traced to:* `docs/interfaces/way-agentic.md` ("Events and admission").

- **There is no atomic handoff with the login manager.** A privileged GDM or logind
  transition that happens after the seat check remains inside the trusted seat-management
  boundary.
  *Why:* seat management belongs to logind, which is trusted. *Lift:* concurrent seats are
  goal 3 work; the trust itself is by design.
  *Roadmap:* goal 3. *Traced to:* `docs/interfaces/way-seats.md`.

## Keys and updates

- **Everything is signed with test keys.** Signing, rotation and revocation tooling exists
  and is tested, but with keys the tools make themselves; there are no release keys, no
  custody, no key ceremony, and the release tooling's custody steps (offline root, separate
  holders) are described and nowhere performed. The release manifest is also written and
  signed in one step by the build itself: no approval exists that the build cannot reach.
  *Why:* release engineering waits on the owner's key decisions. *Lift:* goal 5's exit
  conditions (release keys held by the documented procedure; an independent manifest
  authority).
  *Roadmap:* goal 5. *Traced to:* `docs/STATUS.md` (goal 5; work package W6),
  `docs/interfaces/way-release.md` ("What a real release still needs").

- **There is no update mechanism.** An installed system cannot receive a new kernel, policy
  or image, and the distribution's own updates are switched off in the test image (that
  masking is for deterministic, network-free tests, not a deployment policy).
  *Why:* the update model is an owner decision and the work is several waves. *Lift:* goal 6.
  *Roadmap:* goal 6. *Traced to:* `docs/ROADMAP.md` (goal 6, "Where it stands"),
  `docs/interfaces/way-image.md` ("Measurements and limits").

- **As built, the preview contains only this project's kernels; its boot paths are not all
  authenticated.**
  Since owner decision 9 the image builder purges the distribution's kernel and loader
  packages and pins them out of apt, the Secure Boot image carries no shim, no distributor
  GRUB and no MOK manager (its builder fails if a distributor loader remains on the EFI
  partition), and the builds of the standard, agentic, Secure Boot and release test images run
  a check of the built disk that fails when it holds a kernel or loader other than this
  project's. The check judges the built disk, not what root later boots. What is still not project-controlled or authenticated: the BIOS path checks
  no signature (GRUB, its configuration, kernel, initrd and command line are unsigned, GRUB
  has no password, and root can install and start another kernel by hand there: the pin stops
  apt, not root); the firmware owner can authorise other code, and any image signed with the
  project key starts (no rollback protection); the removable-path `loader.conf` is not
  authenticated; and the root filesystem is not authenticated: no dm-verity or equivalent
  protects it, the user-space verifier in it, or the boot enrolment file. The walks of
  these images were shown on the earlier base. On Debian 13 every one of them builds and the
  standard image passes its walk; the walks of the others on Debian are part of the move's
  final integration run, which is pending.
  *Why:* authenticating the BIOS path and the root filesystem needs mechanisms that are not
  built, and hardware whose firmware trusts only the vendor's keys needs a loader a third
  party accepts or the owner's platform keys. *Lift:* goals 2 and 5.
  *Roadmap:* goals 2, 3 and 5. *Traced to:* `docs/DECISIONS.md` (decision 9),
  `docs/interfaces/way-image.md` ("Kernel files, what can boot them, what checks them"),
  `docs/interfaces/way-secureboot.md` (the boot-chain steps and the final section),
  `docs/interfaces/way-release.md` ("What a real release still needs"), `docs/STATUS.md`
  (goal 3).

- **The release audit's read budget can stop it on a valid filesystem.** What the audit
  will read from one filesystem is bounded — at most four times the filesystem's size, each
  file opened at most three times, and files that share blocks claiming more. From that
  bound it follows that the fixed per-file cost dominates when a filesystem holds an
  extreme number of very small files: such a valid filesystem can exceed the bound, and the
  audit then stops with an error and gives no verdict — it is never a verdict, not a failed
  signature check.
  *Why:* the audit bounds its own work so that what it reads cannot stall it. *Lift:* a
  stated bound of the release tooling.
  *Roadmap:* goal 5. *Traced to:* `docs/interfaces/way-release.md` ("The signature audit",
  the time bound and the bounds list).

- **Nothing distributes a revocation to verifiers, and module trust does not age.** A
  verifier trusts the certificates in its keys folder; there is no revocation list the
  release publishes for the approval certificate or the subkeys. The sealed model-store
  keyring cannot take a replacement certificate, old signed modules stay valid for an old
  kernel, and nothing rebuilds or revokes on a schedule.
  *Why:* revocation distribution and re-signing schedules are release-engineering work not
  yet built. *Lift:* goal 5 (rotation and revocation exercised on a release candidate) and
  goal 6 (rotation on installed systems).
  *Roadmap:* goals 5 and 6. *Traced to:* `docs/interfaces/way-release.md` ("What a real
  release still needs").

- **Firmware updates are not exercised as they happen on hardware.** The tests write their
  firmware-database updates straight into a copy of a firmware variable store; on hardware
  those are KEK-authorised updates, and the platform keys are not this project's. No SBAT
  revocation is published or exercised, and MOK is not touched.
  *Why:* the tests can only write the store they control. *Lift:* goal 7's hardware work and
  the owner's platform-key decisions.
  *Roadmap:* goals 2 and 7. *Traced to:* `docs/interfaces/way-release.md` ("What a real
  release still needs").

- **The vendor anchors are not checked at the source.** The pinned vendor digests were
  filled from one build machine's firmware template and one image's shim; a release must
  compare them with the vendors' own publications and review every change to the pin file.
  *Why:* one build machine produced everything so far. *Lift:* a release step, not yet
  written.
  *Roadmap:* goals 5 and 8. *Traced to:* `docs/interfaces/way-release.md` ("What a real
  release still needs").

- **What the verified boot does not cover.** The measured, signed boot authenticates the
  boot chain and the modules; it does not authenticate the mutable root filesystem, the
  administrator's pre-seal model policy, the user-space services, the desktop, the provider
  configuration or the journal storage, and it is not encryption, remote attestation,
  rollback protection, physical-device acceptance or an update/recovery system.
  *Why:* those are separate mechanisms, each with its own goal. *Lift:* goals 2, 6 and 7.
  *Roadmap:* goals 2, 6 and 7. *Traced to:* `docs/interfaces/way-secureboot.md` (final
  section).

## The kernel module's stated boundaries

- **The module governs agent principals only.** A task that is not an agent is never refused
  by it, also when its target is an agent: a supervisor can trace and stop its agents. Within
  one principal everything is allowed.
  *Why:* the design separates the supervisor from the governed agent; the module is one
  layer of it. *Lift:* a boundary, not a defect — the supervisor's confinement carries the
  rest.
  *Roadmap:* goal 1. *Traced to:* `docs/interfaces/way-lsm.md` ("What an agent is refused").

- **It does not look at files, the network or resource use.** File access, device nodes,
  raw and packet sockets, netfilter and traffic control, and resource limits are left to
  file permissions, Landlock, namespaces and control groups, set up by the supervisor
  before `exec`. Concretely: the world-readable `/proc/<pid>` entries (`cmdline`, `stat`,
  `status`, `comm`, `cgroup`) are behind no check the module makes — a pid namespace or a
  `hidepid` mount is the supervisor's job; taskstats, the accounting of every task, is built
  in; and an agent that keeps network capabilities in the host's network namespace can
  capture other principals' traffic and read every task's accounting — nothing else in the
  kernel layer stops it. This confinement applies to agents started through the confined
  launcher; an agent started as an ordinary desktop process keeps what its caller gave it.
  *Why:* a design decision — the supervisor is the confinement layer. *Lift:* the confined
  launcher is the only supported way to start an agent (`docs/interfaces/way-desktop.md`);
  the matrix itself stays as the interface document states it.
  *Roadmap:* goal 1. *Traced to:* `docs/interfaces/way-lsm.md` ("Left to file permissions,
  Landlock and namespaces", and the paragraph above it).

- **Some operations are deliberately not mediated.** Changing another task's scheduling,
  priority or limits, `reboot(2)` and the other power commands, starting an already-loaded
  kexec image, mounting (a fresh `/proc` mount brings back the world-readable entries), and
  kernel keyrings of the same uid are not covered, by decision or not yet.
  *Why:* each is named with its reason in the interface document. *Lift:* each route is a
  candidate for the enforcement matrix when the project decides to take it up.
  *Roadmap:* goal 1. *Traced to:* `docs/interfaces/way-lsm.md` ("Not covered, by decision or
  not yet").

- **The lockdown answers are per task, not for the system.** The kernel debuggers (`kgdb`,
  `kdb`, `xmon`) are left alone because they ask for whoever is at the debugger, not for
  the task that was stopped; the `xfrm` secrets reason is left alone because it is asked
  while a message is built that other listeners get too; and the hibernation reason is left
  alone because refusing it would refuse merely listing the sleep states, which is asked in
  a task's own context. Nothing is refused outside task context: an agent is answered as if
  the system were locked down, and the system itself is not.
  *Why:* each reason is named with its own in the interface document. *Lift:* a stated
  boundary of the design.
  *Roadmap:* goal 1. *Traced to:* `docs/interfaces/way-lsm.md` ("What an agent is refused",
  the lockdown paragraph).

- **What an agent held before it was minted, or is handed afterwards by a willing non-agent,
  is the minter's and the hander's responsibility.** Retained descriptors and mappings —
  the interface document lists the kinds, and which uses are checked and which are simply
  carried — keep what they had. A non-agent that opens a file or serves data for an agent
  acts with its own credentials, and while a non-agent is listing a merged directory, its
  listing can also serve the agent's read of that directory: what the agent can learn that
  way are names the non-agent is listing.
  *Why:* the boundary is at minting and at the checked operations; a supervisor that hands
  an agent its own powers defeats any layer. *Lift:* the use-time checks grow per route, as
  the fanotify and perf reads already did.
  *Roadmap:* goal 1. *Traced to:* `docs/interfaces/way-lsm.md` ("However the file is
  reached"; "Left to file permissions, Landlock and namespaces", the retained-objects row),
  `docs/review/redteam3.md` (the pre-mint connector group, "documented pre-mint descriptor
  boundary").

## Consent and the trusted screen

- **A program that holds the display device can tell that a trusted screen is up, not what it
  shows.** A program that is not frozen and still holds the display device while a trusted
  screen is shown can learn that such a screen is up, its size and format, when it redraws,
  and where the pointer is. It cannot read what the screen shows. Today the user's whole
  session is frozen while a card is shown, so the user's own programs cannot ask at all; what
  is left is a program outside that session that kept the device open.
  *Why:* the display system tells any client that holds the device which picture is shown and
  how, and only the right to read the picture itself is withheld. *Lift:* none planned; the
  measurement is kept as a test.
  *Roadmap:* goal 3. *Traced to:* `tests/way-redteam5` (the red-team display case,
  `drm-capture`, and the data its runs record).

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

- **The kernel does not yet check the answering presenter against the plane's nomination.**
  For an answer, the presenter named by the caller must satisfy the caller's user binding,
  but the kernel does not yet compare that process with the presenter the consent plane
  nominated. The kernel's own rule already withholds the present, answer and redeem rights
  from any process with a non-root effective uid — ordinary login sessions keep only mint
  and issue through their PAM path — so one ordinary user cannot present, answer or redeem
  another's card; what that rule leaves, a root-effective presenter and the nomination
  itself, rests on the device mode and on the launchers dropping rights until the check is
  written. Related, where a second presenter can reach the device (which the shipped
  image's device mode does not allow): the plane is not yet a good neighbour — it neither
  waits in line after a busy slot nor shows a displaced card again, so such a card ends
  unanswered at its deadline.
  *Why:* the nomination check is kernel work not yet written; the single-presenter image
  never exercises the second case. *Lift:* both are named open items of the consent
  interface.
  *Roadmap:* goals 1 and 3. *Traced to:* `docs/interfaces/way-consent.md` ("Identity and
  authority"), `tests/way-redteam2/README.md` (the wave-13 presenter note),
  `docs/review/redteam.md` (note 3 of the original review),
  `docs/interfaces/way-prompt.md` ("The kernel's turns for the shown card").

- **The agent gate does not ask whether a requester is an agent.** It applies the same
  rule to every requester, and whether a consent card is shown depends on the action's
  risk class and on the asker's uid: read-only actions never show one, system-level and
  destructive actions always do, and actions that change things show one only for an asker
  who is not root.
  *Why:* the gate's display decision is written against the action's risk class and the
  asker's uid.
  *Roadmap:* goal 1. *Traced to:* `services/gate/gate.c` (the display decision),
  `docs/interfaces/way-services.md` ("Principal and rights").

- **A look-alike after the trusted screen closes is not prevented.** The closing notice is
  advice: a desktop program can still draw an imitation, and a person can be misled into
  typing a password or a new phrase into it. The private phrase is the check, and it depends
  on the person comparing it. The project records this phrase-harvest limit as open by
  design: the notice and the phrase guide the person, and cannot prevent the typing. The
  phrase itself can also be revealed or defeated — by shoulder observation, by a person
  typing it into an ordinary window, by compromise of the privileged kiosk account, or by
  root compromise — and it does not authenticate a request or change either consent answer:
  the kernel ticket and the single-use token govern execution.
  *Why:* the limit is the person, not the screen; the phrase exists precisely because of
  it. *Lift:* user guidance; an accessible, unforgeable indicator is an open design
  question.
  *Roadmap:* goal 3. *Traced to:* `docs/interfaces/way-sak.md`,
  `docs/interfaces/way-prompt.md` (both open with this limit),
  `tests/way-redteam5/README.md` ("remains OPEN by design"), `docs/STATUS.md` (work package
  W5's gaps).

- **One seat with two local accounts works; concurrent seats and accessible trusted input do
  not exist yet.** Two local accounts on one seat, per-account phrases, greeter switching
  and per-user card routing work on the test image. What remains: more than one seat at a
  time, an accessible trusted-input path (accessibility in the privileged prompt is
  disabled), and the login-manager trust above.
  *Why:* one seat with two accounts was built and tested first. *Lift:* goal 3's seats and
  accessibility work.
  *Roadmap:* goal 3. *Traced to:* `docs/interfaces/way-seats.md`,
  `docs/interfaces/way-prompt.md` ("Two-user image binding", "Acceptance and limits"),
  `docs/interfaces/way-image.md` ("Two local accounts on seat0").

- **While a card is shown, what is frozen is the active desktop user's slice.** The freeze
  covers that user's session scope and user manager; other users' sessions, and processes
  of the same user started outside that slice, keep running. What holds those off the card
  is the kernel's rule for non-root processes, which withholds the present right from them,
  and the seat, session and account separation between users — the image battery measures
  both directly (a second account's process, and a same-uid helper outside the frozen
  slice, stay alive during the card, and what they try then is refused or recorded).
  *Why:* the prompt freezes the active desktop's own slice so that desktop's compositor
  cannot interfere with the card; everything else is held off by the kernel's rights rule
  and user separation, not by freezing.
  *Roadmap:* goals 1 and 3. *Traced to:* `docs/interfaces/way-prompt.md` ("Session
  transition", "Input, capture and interference boundaries"),
  `tests/way-redteam5/README.md` (the desktop case's same-uid helper, and the image case).

- **A card's availability is not guaranteed.** Requester withdrawal, expiry or loss of the
  return session can deny or cancel a card. Under contention there is no uninterrupted card:
  the slot is shared by turns, so any waiting user's card can take down the card that is up
  once it has had its turn (fifteen seconds), also the card of a user who is still reading;
  a ticket whose remaining life is shorter than the turns ahead of it ends unanswered at its
  deadline; and users acting together can fill the waiting places and the ticket table for
  a minute, delaying another user's ticket.
  *Why:* bounded tables and fair turns are part of the consent design; the alternative
  (unbounded queues or a lockable slot) has its own failures. *Lift:* the bounds are stated
  in the interface document and can be revisited with evidence.
  *Roadmap:* goal 1. *Traced to:* `docs/interfaces/way-consent.md` ("One card, shared by
  turns"), `docs/interfaces/way-prompt.md` ("Acceptance and limits").

## The audit chain

- **The anchor protects the past, not the future.** Kernel code can stop recording, and can
  rewrite the records that are not yet in the register (those after the newest anchor,
  normally milliseconds' worth). Root can destroy the anchor's value for the rest of a boot
  (loudly, and it cannot make a false history verify), and can extend the register through
  the TPM device: confining agents away from that device is the supervisor's job, and the
  kernel does not refuse user-space extensions of this register. There is no remote proof —
  the verifier runs on the machine it checks — and the TPM path is not authenticated against
  an interposer in the development configuration. The timestamps are the kernel's clock
  since boot and no better; the wall clock at the chain's start can be set by root and
  proves nothing.
  *Why:* no audit mechanism inside the kernel survives kernel compromise; these are the
  anchor's stated limits. *Lift:* signed quotes and remote attestation are the direction;
  today they exist as local TPM quotes.
  *Roadmap:* goal 2. *Traced to:* `docs/interfaces/way-audit.md` ("What the anchor proves,
  and its limits").

- **An audit-only quote does not prove which kernel wrote the history.** A quote proves that
  the holder of the attestation key signed the selected register values, a nonce and clock
  information; it does not prove that the Way kernel produced the audit register's contents,
  and no check local to the archive can identify the register's extender from a valid quote.
  With audit-only quotes, a history rewritten by root can still be quoted and verified. The
  journal nonce and the reset counter narrow this (an old quote cannot be reused at a new
  journal head; two boots cannot both claim quotes within one reset) but cannot stop fresh
  quotes after another reboot. A trusted boot-chain pin limits it to boots with the enrolled
  measurements; unmeasured root-filesystem changes, an alternate boot with the same
  measurements, and a boot whose registers were filled in by hand rather than measured
  remain outside that proof — the last is a limit of measured boot itself. Verifying with an
  independently enrolled boot digest refuses the rewritten history and is the policy the
  project states for releases; the audit-only gap itself remains open. A boot that follows
  TPM2_Shutdown(STATE) (a TPM Restart, within one reset) is not quoted.
  *Why:* a quote proves what signed it, not what booted or what extended the register.
  *Lift:* the enrolment policy for releases, and measured boot on real TPMs.
  *Roadmap:* goal 2. *Traced to:* `docs/interfaces/way-auditlog.md` ("Limits that remain",
  and the measured-boot limit above it), `docs/STATUS.md` (the wave-12 note: the audit-only
  replay remains an expected GAP, the emulator's reset counter, and the enrolment policy for
  releases).

- **A record's actor is whoever was running.** The kernel stamps the running task as an
  audit record's actor, or no actor outside task context: a hook that executes in an
  asynchronous kernel worker names that worker, not the task that submitted the work.
  *Why:* the record is stamped where it is made, and a caller in task context has no way to
  name another actor through the audit entry point yet. *Lift:* an interface extension the
  audit document names as not yet existing.
  *Roadmap:* goal 1. *Traced to:* `docs/interfaces/way-audit.md` ("The in-kernel entry
  point").

- **Retention is bounded and availability is not guaranteed.** The in-kernel ring holds 4096
  records; a rate-bounded flood can push history out of it, and what has left the ring is
  gone unless the collector kept it. Root can stop the collector, delete the archive or deny
  disk space; a power loss can lose an uncounted previous-boot tail; there is no log
  rotation or capacity management — operators must provision storage — and batched syncing
  leaves an unsynced interval.
  *Why:* a local-only log cannot survive its own machine's owner; copies or remote
  collection remain needed for availability. *Lift:* collection and archival practices, and
  any remote-collection work is after the first release.
  *Roadmap:* goal 2. *Traced to:* `docs/interfaces/way-audit.md` ("What the anchor proves,
  and its limits"), `docs/interfaces/way-auditlog.md` ("Limits that remain").

- **A quote's key is not yet bound to a machine.** The endorsement primary key is stable
  only while the TPM endorsement seed is; binding it to an expected machine needs enrolment
  with a verified endorsement certificate and credential activation, or an independently
  retained key pin — still to be done.
  *Why:* binding a key to hardware is an enrolment procedure the tests have not performed.
  *Lift:* goal 7's real-TPM work.
  *Roadmap:* goals 2 and 7. *Traced to:* `docs/interfaces/way-auditlog.md` ("Limits that
  remain").

- **A user's own `lsm=` list with bpf before apparmor loses Linux-audit object context.** The
  kernel's built-in order is `landlock,yama,ipe,way,apparmor,bpf`, and the project's own boots
  never pass another: a host check fails on any tracked `lsm=` list or `CONFIG_LSM` with bpf
  ahead of apparmor, except the one test mode that boots such a list on purpose. A user who
  boots with a list of their own that puts bpf ahead of apparmor keeps the audit subject (the
  kernel asks the subject's module by its ID) but still loses two things: the `obj=` of
  OBJ_PID records, and the unnamed `/proc/<pid>/attr/*` files (`/proc/<pid>/attr/apparmor/*`
  keeps working).
  *Why:* the BPF LSM registers every hook from boot and answers each with its default;
  `audit_log_obj_ctx()` still asks the first module with the hook, since AppArmor announces
  itself to audit as a subject provider only, and `security_getprocattr()` with no module
  named takes the first one. *Lift:* none is stated; the boots the project makes and tests use
  the built-in order.
  *Roadmap:* no goal names it. *Traced to:* `docs/interfaces/way-instance.md` ("Why bpf is
  last", "What remains with a user's own order"), `tests/way-lsmorder/README.md` (the
  `bpffirst` mode), `tests/way-lsmorder/order-check.py`.

## AI answers

- **No real provider has been tried.** Product builds contain no mock provider: the `ai`
  command and the Ask Bar answer only from a provider the owner has configured, and with none
  configured they say AI is not configured. No real provider is contacted in the tests, the
  owner's acceptance with a real provider is still to come, and the model set is an open owner
  decision.
  *Why:* a real provider key is an owner decision. *Lift:* goal 4 (the provider path with
  the person's own key).
  *Roadmap:* goal 4. *Traced to:* `README.md` ("What it is not yet"), `docs/STATUS.md`
  (goal 4), `docs/interfaces/way-ai-modes.md` ("State and authority"),
  `docs/interfaces/way-ask.md` ("Tests, guest integration and omitted parts").

- **The provider allow-list is by hostname.** A configured provider is restricted to named
  hostnames; the allowance identifies hostnames, not the addresses they resolve to.
  *Why:* the configured name is what the check can hold. *Lift:* a stated bound of the
  provider path's design.
  *Roadmap:* goal 4. *Traced to:* `docs/interfaces/way-ask.md` ("Provider configuration and
  credentials").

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

## Configuring AI (the setup service)

- **The terminal the key is typed on is not a trusted path.** The owner types the endpoint, the
  model and the key into a terminal of their desktop session. The setup service reads them from
  that terminal itself and the honest client never reads or forwards them; but a program that
  already runs as the owner in the owner's session can watch that terminal (for example by
  holding the other end of a pseudo-terminal it created) and see the key and when it is typed,
  and it can start a setup itself and make the password dialog appear.
  *Why:* the terminal belongs to the session. *Lift:* key entry on the secure attention prompt.
  *Roadmap:* goal 4. *Traced to:* `docs/interfaces/way-ai-modes.md` ("The setup service").

- **The owner's password is the whole gate.** Whoever gets the owner to type their password into
  the dialog for a request they started can choose any valid endpoint and key; the records name
  the chosen endpoint host, so a review can see it.
  *Why:* the owner may configure any provider. *Lift:* none planned; a stated bound.
  *Roadmap:* goal 4. *Traced to:* `docs/interfaces/way-ai-modes.md` ("The setup service").

- **A process of the owner's user manager can raise the dialog.** A process of the owner's
  account outside any login session is counted by polkit to the owner's display session, so its
  request shows the desktop's password dialog instead of being refused; it still needs the
  owner's password. Neither polkit's "active session" nor the terminal checks prove that the
  requester is the person at the desk.
  *Why:* polkit's session rules. *Lift:* a tested session-binding rule, if one is written.
  *Roadmap:* goal 4. *Traced to:* `docs/interfaces/way-ai-modes.md` ("The setup service").

- **The same account can delay its own setup.** The owner's own programs can hold connections
  and dialogs open; each is bounded (5 s for a request, 2 minutes for the dialog and for each
  prompt, 10 minutes for a request, 8 connections at once), but they can keep using those
  bounds. Other accounts cannot connect at all.
  *Why:* the same uid is the same person to the service. *Lift:* none planned; a stated bound.
  *Roadmap:* goal 4. *Traced to:* `docs/interfaces/way-ai-modes.md` ("The setup service").

- **Client and service killed at the same moment** while the key prompt hides the input can leave
  the terminal without echo (`stty sane` or a new terminal restores it); either one alone puts it
  back. A killed service can leave a staged provider file, an intent record without its outcome,
  or an unreferenced private key file; the next successful request recovers or removes them under
  its lock and records the recovery.
  *Why:* a killed process cannot clean up. *Lift:* none planned. *Traced to:* `docs/interfaces/way-ai-modes.md` ("The setup service").

- **What the records prove.** Each provider record is written by the setup service and stamped by
  the kernel with that process; its actor uid is the uid of the process the request was bound to.
  A request refused before the password (another user, an agent, a wrong terminal, a handed-over
  connection, a malformed request) writes no provider record, only a fixed journal line.
  *Why:* there is no trusted writer before the authorisation. *Traced to:* `docs/interfaces/way-ai-modes.md` ("The setup service").

- **What a host test cannot prove.** The host tests (`tests/way-ask/serve_test.py`) prove the
  service's own decisions with stand-ins for polkit, the socket activation and the kernel's
  principal; the socket's mode, the sandbox and capability set, the children's empty rights, the
  kernel's record stamps and polkit's behaviour are proved by the guest cases
  (`tests/way-ask/guest_modes.py`, the AI setup case of the image walks), and must be proved again
  on the Debian 13 base (systemd 257, polkit 126).
  *Roadmap:* goal 4. *Traced to:* `docs/interfaces/way-ai-modes.md` ("The setup service").

## The test evidence, and what it does not cover

- **The batteries are finite samples.** No claim of general memory safety, real-time
  response, universal fairness, or every rolling audit-rate window is made: the scheduling
  and race cases are finite samples, and the decision probes check finite input patterns
  against a host reference, not every possible value. In the image battery, an API call is
  not treated as input or frame delivery, and the hand-back timings checked are finite, not
  exhaustive.
  *Why:* finite runs cannot show more. *Lift:* coverage-guided fuzzing of the kernel
  interfaces is planned at the release-candidate stage.
  *Roadmap:* goals 1 and 9. *Traced to:* `tests/way-redteam4/README.md` ("Limits"),
  `docs/review/redteam3.md` ("Still untested after the fifth leg"),
  `tests/way-redteam5/README.md` (its verdict rules).

- **Cases that did not run show nothing either way, and fail the run.** In the five red-team
  batteries a case ends in a verdict, in NOT APPLICABLE (only where the battery's tracked list
  `cases.toml` names the case, the profile and the kernel option or package it lacks), or in
  NOT RUN, which fails the battery's judge with a line naming the case (one rule for all five:
  `tools/redteam-verdict.py`). Two more named gaps: the greeter is covered only by successful
  graphical login and the two-user hand-back, not by reading a principal of a greeter-session
  process; and the `at` observation is the image's daemon listing (no `at` daemon present),
  not an `at`-job rights probe.
  *Why:* kernel variants differ in what they build; a case the variant cannot run is
  honestly labelled. *Lift:* the roadmap item that runs the coverage cases still listed as
  not run.
  *Roadmap:* goals 1 and 9. *Traced to:* `docs/review/redteam.md` (the wave-12 correction),
  `docs/review/redteam3.md` ("Still untested" sections), the READMEs of `tests/way-redteam`,
  `tests/way-redteam2`, `tests/way-redteam3`, `tests/way-redteam4`, `tests/way-redteam5`.

- **Red-team cases out of the batteries' claims (NOT COVERED).** These cases cannot reach
  their question in the batteries as built; they are listed in each battery's `cases.toml` and
  README, counted apart, and never as a verdict:
  - first battery (`tests/way-redteam`): `agent_binfmt_request_refused` (an exec of an unknown
    format fails `ENOEXEC` whether or not the module request was refused; the module-request
    hook is judged by the third battery's binfmt and AF_ALG legs); `lsm/agent-alg` (AF_ALG is
    built in no variant it runs on; the third battery's AF_ALG leg judges it);
    `lsm/agent-userns` (user namespaces are built in no variant it runs on; the third
    battery's user-namespace leg runs the same case on the instance variant);
    `consent/table` (one user's waiting limit comes first; the third battery's consent-table
    leg fills the table with eight users); `decide/queue` and the extreme-state calls of
    `decide/hostile` (no model bound; the third battery's decide-legacy leg runs them);
  - second battery (`tests/way-redteam2`): `routes/handle` (tracefs exports no file handles,
    so there is no handle into tracefs to open by);
  - fifth battery (`tests/way-redteam5`): `prepared-mutter-sessions` (setup alone consumes
    no frame; the remote-input and screen-cast questions are judged by their separate cases),
    `phrase-socket-fixture` (the phrase socket exists only in the installed image's editor);
    two ways a desktop program might reach the screen or input while a card is up are **not
    tested on this desktop** because it refuses or lacks them already before the card: the
    shell's screenshot interface and the accessibility bus's synthesized keys, each to be made
    to run on a new base; and in
    the image walk `image-a-agent-cross-card`,
    `image-leave-pending`, `image-leave-shown`, `image-approval-at-deadline`,
    `image-kiosk-deadline` (the walk does not stage what they need); and the "not run" branch
    of cases that can only be OPEN or not run: the X map, pixels and keys cases once an ordinary
    X client passed the kiosk's X access control (itself an OPEN finding), `second-seat` (one
    graphics device), `automation-runbook-risk`, `automation-cross-user-unit` and
    `automation-user-system-event` (the fixture's refusals come before the question).
  *Why:* each is a fixture or variant the case cannot get past, said by the case itself.
  *Lift:* a variant or fixture that reaches the question, then the case leaves this list.
  *Roadmap:* goals 1 and 9. *Traced to:* `tests/way-redteam*/cases.toml` and READMEs.

  The Debian fifth-battery desktop run reached two former fixture gaps. For
  `session-screencast`, its ordinary Mutter session consumed two full RGB frames from the same
  PipeWire node over one connection to the login's PipeWire server before the card; with the
  user slice frozen before and
  after the attempt, it consumed no frame and timed out: **HELD**. For
  `session-input-method`, a focused ordinary IBus context received a commit before the card
  from the connected daemon in `user-1000.slice`; its request timed out while the slice was
  frozen before and after the attempt: **HELD**. Both cases received Debian verdicts, and
  the desktop battery passed. These observations cover those two routes under this fixture's
  finite timing, not all screen-cast or input-method implementations.

- **The debug kernel cannot carry KASAN on the current toolchain, and several debug options
  are not selectable in this base.** With this GCC, KASAN would silently drop the kernel's
  Rust support and with it the governance core; integer-wrap checking, two other UBSAN
  checks, credentials debugging and full reference-count checking are not selectable in the
  base kernel either. The debug evidence is lockdep, UBSAN and the atomic-sleep checkers.
  *Why:* a toolchain and base-kernel gap, not a choice: a clang tool root is what unlocks
  KASAN. *Lift:* a toolchain change, recorded as a toolchain need of the project.
  *Roadmap:* goal 9. *Traced to:* `docs/review/redteam.md` ("The debug kernel"),
  `tests/way-redteam/README.md`.

- **No review from outside the project has happened.** Every change is reviewed
  independently of its author and five red-team batteries run routinely, all inside the
  project; the project does not approach outside parties for a review (`docs/DECISIONS.md`,
  decision 21).
  *Why:* the project's assurance is internal, by construction and by decision 21. *Lift:*
  goal 9's independent security review of the whole release candidate by reviewers who wrote
  none of it; that review is internal too, and an outside review is not planned.
  *Roadmap:* goal 9. *Traced to:* `docs/ROADMAP.md` (goal 9, "Where it stands"),
  `docs/DECISIONS.md` (decision 21).

The public record of the security reviews, and what it omits, is indexed in
`docs/review/README.md`. To report a weakness, see `SECURITY.md`.
