# Security model

This document is for a reader outside the project: a security reviewer, or a careful tester
deciding what to rely on. It says what the system is for, who acts in it, which boundaries it
draws, where each one is enforced, what each one promises, which test shows it, and what it
does not promise. The limits are the point of the document.

Every statement here points at the code or the tracked test it was checked against. Kernel
files are named by their path in the kernel tree that `kernel/series/` builds (the tree id in
`kernel/series.tree`); other paths are in this repository. Where an interface document under
`docs/interfaces/` is named, it is the detailed contract. The full list of what the system does
not protect is `docs/LIMITATIONS.md`; this document does not replace it.

**The preview is a preview.** It runs in virtual machines only, it is signed with test keys, it
has no update mechanism, and no person outside the project has reviewed it. Do not rely on it
to protect anything (`README.md`, "What it is not yet"; `SECURITY.md`, "Supported versions").

## What the system is for

The system is a Linux kernel with a security module, `way`, and services around it. Its job is
to let a person run an AI agent on their machine and keep that agent governed from below:

- the agent runs as a *principal* the kernel knows, with rights that can only shrink
  (`security/way/principal.h`);
- the kernel refuses the agent a fixed list of routes into the kernel and into other tasks,
  whatever Linux capabilities the agent holds (`security/way/enforce.c`);
- an action that needs the person's approval becomes a kernel ticket, the person answers on
  a trusted screen, and the approval is a single-use token the kernel checks
  (`security/way/consent/`);
- each governance decision is a record in a hash chain that the kernel extends into a TPM
  register (`security/way/audit.c`, `security/way/audit_anchor.c`).

The kernel governs agents. It does not govern the person, the person's own desktop programs,
or the services that set governance up. Those are trusted, or out of scope, as stated below.

## The actors

| Actor | What it is | How the system treats it |
|---|---|---|
| The person | The human at the keyboard of the virtual machine | Trusted to read the card and compare the private phrase. Nothing stops the person from typing a secret into a look-alike window (`docs/interfaces/way-sak.md`) |
| The person's desktop programs | Ordinary processes of the logged-in user | Not governed by the kernel module. Login sessions keep only the mint and issue rights (`desktop/prompt/pam_way_rights.c`) |
| An agent | A process whose principal carries the agent flag | Governed: refused the routes in `security/way/enforce.c`, confined by the launcher when started through it (`services/tools/way_launch.c`) |
| A program the agent starts | A child of an agent | Inherits the agent's principal and its rights as a ceiling; it is the same agent to the kernel (`security/way/cred.c`, `way_cred_prepare`) |
| A model (provider) | A remote AI provider the owner configured | Its output is untrusted text. It is labelled and shown; it does not create an action (`docs/interfaces/way-ai-modes.md`, "State and authority"; `services/gate/verb_registry.c`, `llm.chat`) |
| A model (in the kernel) | A small integer model run by the decision core | Advice only. Every schema starts in shadow authority, and the one live call site cannot change the kernel's action (`docs/interfaces/way-decide.md`, "Contract"; `drivers/way/hook/way_hook_oom.c`) |
| The supervisor and launcher | Root programs that mint agents and set up their confinement | Trusted. They decide what an agent holds before it is minted |
| The trusted services | Consent plane, action gate and its executor, session supervisor, prompt kiosks, audit collector | Trusted for their role, each started with only the rights of that role (`services/tools/way_launch.c`; `docs/interfaces/way-w1.md`, "Rights and session setup") |
| Distribution root, PID 1, the login manager | The base system's administrators | Trusted. Their compromise is outside the threat model (`docs/LIMITATIONS.md`, "What the system trusts") |
| The kernel | The running kernel and anything that can write its memory | Trusted. No mechanism inside the kernel survives kernel compromise (`docs/interfaces/way-audit.md`, "What the anchor proves, and its limits") |
| The VM owner, the firmware and the TPM | Whoever controls the virtual machine, its firmware store and its software TPM | Trusted. The VM owner can replace firmware, TPM state and disk (`docs/interfaces/way-secureboot.md`, "Test boundary and remaining limits") |

## What is assumed

These assumptions hold for every boundary below. If one is false, the boundary promises nothing.

- **The kernel is trusted.** Code that can write kernel memory can stop recording, change
  rights and rewrite unanchored audit records (`docs/interfaces/way-audit.md`).
- **The firmware, the VM controller and the TPM are trusted.** In the preview the TPM is
  software; it is evidence for the tests, not an anchor against the VM owner
  (`docs/interfaces/way-secureboot.md`, final section).
- **Distribution root, PID 1, the login manager and the trusted services are trusted.** Root
  can deny service, delete the audit archive and extend the audit register
  (`docs/interfaces/way-auditlog.md`, "Limits that remain"; `docs/interfaces/way-audit.md`).
- **The module is in force.** It governs only a boot whose LSM list contains `way`. The
  built-in list is `landlock,yama,ipe,way,apparmor,bpf` (`kernel/configs/way-lsm.config`). A
  boot that leaves `way` out has no principals and no rights, and the consent device is not
  created (`security/way/cred.c`, `way_enabled`; `security/way/consent/way_consent_main.rs`,
  `prepare`; shown by `sh tests/way-lsm/run.sh off`).
- **Agents enter through the launcher.** An agent started as an ordinary desktop process
  keeps what its caller gave it (`docs/interfaces/way-desktop.md`, "Trust boundary and input
  injection"; `docs/LIMITATIONS.md`).
- **The person reads the card.** The private phrase is a check only if the person compares
  it (`docs/interfaces/way-sak.md`).
- **The model's output is untrusted.** Nothing in the system treats an answer as a command.

## What "AI not configured" means

It is an operating mode, not a missing part (`docs/DECISIONS.md`, decision 8). With no
provider selected, or a selected provider without a usable credential, the broker answers
`AI_NOT_CONFIGURED` and makes no network request. The `ai` command then exits 3 and says AI is
not configured. The agent gate, the consent path, the exact verbs and the audit chain work the
same as with a provider. Product builds contain no mock provider, and the image staging gate
refuses an image that does (`docs/interfaces/way-ai-modes.md`, "State and authority";
`tests/way-image/ai_product_check_test.py`; `tests/way-ask/modes.py`).

## The boundaries

One line per boundary. "Shown by" names the suite or test that exercises the promise; the
batteries are run by hand on a machine with KVM, not by the hosted checks (`README.md`,
"Checks on every push"). "Not promised" is part of the boundary, not a footnote.

| Boundary | Enforced where | Promise | Shown by | Not promised |
|---|---|---|---|---|
| Principals and rights | Kernel: `security/way/cred.c`, `security/way/attr.c`, `security/way/principal.h` | A principal's rights only shrink. An agent cannot mint, and minting clears the mint right. Any task whose effective uid is not root keeps at most mint, consent issue, audit read and write, decide and model use | `sh tests/way-lsm/run.sh normal` (`tests/way-lsm/guest/t_attr.c`); KUnit suite `way` (`security/way/way_test.c`, `sh tests/way-lsm/run.sh kunit`) | The automatic reduction at a uid change or exec writes no record. A process with effective uid 0 and a user's real uid keeps root rights. Every process root starts at a non-root uid without a login session keeps the six non-root rights, model use among them (`docs/interfaces/way-lsm.md`, "Principal"; `docs/interfaces/way-store.md`) |
| What an agent is refused | Kernel: `security/way/enforce.c` | Whatever capabilities it holds, an agent is refused: loading, unloading or requesting a kernel module; loading or unloading a kexec image; the `bpf(2)` call; perf events; tracing or signalling a task of another principal; every lockdown-guarded interface asked in its own task, apart from the debugger, `xfrm` and hibernation reasons; opening anything on tracefs, debugfs or a bpf filesystem; fanotify marks on mounts and permission events, and the powers of a privileged fanotify group; the kernel log; Linux audit requests other than user messages; the process events connector's groups. A refused call fails with `EPERM` and leaves an audit record (routine process listings excepted); a fanotify group the agent makes is made unprivileged instead of refused | `sh tests/way-lsm/run.sh normal` and `routes` (`tests/way-lsm/guest/t_enforce.c`, `t_routes.c`, `t_handed.c`); `sh tests/way-redteam/run-rt.sh normal`, group `lsm/capped-agent-routes`; `tests/way-redteam2/`, `tests/way-redteam3/`, `sh tests/way-redteam4/run.sh routes` | A task that is not an agent is never refused, also when its target is an agent. Within one principal everything is allowed. The module does not look at files, the network or resource use. Descriptors and mappings held before minting, or handed over by a non-agent, keep what they had except where a use is checked. Not covered: scheduling and limits of other tasks, `reboot(2)` and power commands, starting an already-loaded kexec image, mounting, same-uid keyrings. Lockdown answers are for the agent's task, not for the system (`docs/interfaces/way-lsm.md`, "What an agent is refused", "Left to file permissions, Landlock and namespaces") |
| Agent confinement | User space: `services/tools/way_launch.c`, `services/tools/way_agent_confine.h`, `services/tools/way-agent-run` | An agent started by `way-launch agent` has a non-root uid, no supplementary groups, no descriptor above stderr, only the consent issue right, no new privileges, and a Landlock domain (ABI 10 or refused) that denies file writes, devices, pathname sockets but the gate's, TCP and UDP, and scopes abstract sockets and signals | `sh tests/way-w1/run.sh`; `sh tests/way-desktop/run.sh` (`docs/interfaces/way-w1.md`, "Agent confinement and resource records") | An agent started any other way. Read access to `/proc` stays (cross-principal tracing is still the module's). Resource limits are the transient unit's control group, observed after the fact, not a kernel hook per allocation |
| Consent tickets and tokens | Kernel: `security/way/consent/` (`way_consent_main.rs`, `table.rs`) | A ticket is stamped with the calling process's kernel identity, never a field it supplies. An approval is redeemed at most once, by a holder of the redeem right, only for the same requester, verb and SHA-256 of the request, and only before one deadline on a clock that counts during sleep. A wrong token, verb or hash burns the approval. Each change of a ticket is recorded on the audit chain before it is made; a change whose record is refused does not happen | `sh tests/way-consent/run.sh normal` (`tests/way-consent/guest/consent.c`); host tests of the same Rust files (`hosttests/way-consent/`); the consent cases of `tests/way-redteam*/` | The kernel does not know what an action means: the executor must rebuild the hash from the action it is about to perform. The kernel does not yet check the answering presenter against the plane's nomination. Arming delay, noun confirmation, display and input protection are the presenter's job. A card's availability is not guaranteed: one shown card, shared by turns, with small fixed tables (`docs/interfaces/way-consent.md`, "Identity and authority", "One card, shared by turns", "Presenter, executor and service seam") |
| The action gate and its executor | User space: `services/gate/gate.c`, `services/gate/restart_executor_systemd.c`, `services/compat/way_ticket_kernel.c` | System-level and destructive actions always need a card; changing actions need one for a requester that does not act for root; read-only actions never do. The executor runs an action only after the kernel's redeem returned 0, with fixed arguments and no shell, and a repeated poll cannot run it again | `sh tests/way-w1/run.sh`; `sh tests/way-services/run.sh` | The gate does not ask whether the requester is an agent; the card depends on the risk class and the uid the requester acts for. The only installed target is a harmless test service. Compromise of the gate, the supervisor or root is outside the model (`docs/interfaces/way-w1.md`, "Remaining boundaries") |
| The trusted screen | Kernel: `drivers/virtio/way_sak.c`, `drivers/virtio/virtio_input.c`. User space: `desktop/prompt/` | The card is drawn by a separate kiosk on VT 8 under its own uid; an ordinary login uid cannot reach that kiosk's runtime directory. Ctrl+Alt+F10 on the QEMU virtio keyboard is recognised in the driver's receive path, before the input core, and only a root reader of `/dev/way-sak` sees it. The person's private phrase appears on the trusted screens; with no phrase set, a card does not start (`desktop/prompt/session-control`, `select_indicator`) | `sh tests/way-prompt/run.sh`; `sh tests/way-sak/run.sh`; `sh tests/way-seats/run.sh`; `sh tests/way-redteam5/run.sh desktop` and `image` | A look-alike after the trusted screen closes is not prevented: this case is open by design (`tests/way-redteam5/README.md`). The chord is implemented for the virtio keyboard only. A program that still holds the display device can tell that a trusted screen is up, not what it shows. No accessible trusted input, no concurrent seats. Guest root, the VM controller and the virtio driver stay trusted (`docs/interfaces/way-sak.md`, `docs/interfaces/way-prompt.md`) |
| The audit chain | Kernel: `security/way/audit.c`, `security/way/audit_anchor.c`, `security/way/audit_dev.c`, `security/way/audit_limit.c` | Records are numbered from 1 at each boot without holes; each hash covers the record and the hash before it. The newest hash is extended into a TPM register (PCR 13 by default). No interface lets root change a record. The actor in a record is stamped by the kernel. Reading needs the audit read right and `CAP_AUDIT_READ`. Each principal's records are rate-limited, and what was not recorded is counted in a gap record | `sh tests/way-audit/run.sh normal`, `tamper` and `notpm` (`tests/way-audit/guest/t_tamper.c`, `t_a_consistent_rewrite_is_caught_by_the_register`); KUnit suite `way_audit_limit` | The kernel can stop recording and can rewrite records not yet anchored. Root can extend the register, which makes the true history fail to verify for the rest of the boot. The ring holds 4096 records. The verifier runs on the machine it checks; there is no remote proof. Timestamps are the kernel's clock since boot. The TPM path is not authenticated in the development configuration (`docs/interfaces/way-audit.md`, "What the anchor proves, and its limits") |
| The audit journal and quotes | User space: `services/auditlog/` | The collector copies records with the audit read right only and appends to its journal; the verifier detects edited frames and missing records, and checks the journal against the live chain and the register. A quote is bound to a journal nonce and the TPM reset counter | `sh tests/way-auditlog/run.sh`; `sh tests/way-auditlog/host.sh`; `sh tests/way-auditquote/replay.sh` and `secureboot.sh` | An audit-only quote does not prove which kernel extended the register; a history rewritten by root can still be quoted and verified unless verification uses an independently enrolled boot digest. Root can stop the collector, delete the archive or fill the disk. The quote key is not bound to a machine (`docs/interfaces/way-auditlog.md`, "Limits that remain") |
| The model store | Kernel: `drivers/way/store/` (`verify.c`, `objects.c`, `way_store_main.rs`) | After the store's keyring is sealed, a model registers only with a SHA-256 fs-verity builtin signature that verifies against that keyring; the filesystem's own signature setting does not matter. Model bytes never change and model mappings cannot be writable or executable. Each call, mapping and fault checks the caller's current right, also for root | `sh tests/way-store/run.sh`; host tests `hosttests/way-store/` | Root before sealing is trusted. Root after sealing can still deny service, and removing a signer does not revoke a registered model. An attacker who can replace the boot kernel or write kernel memory is outside this protection. Already-faulted pages are not revoked by dropping a right (`docs/interfaces/way-store.md`, "Authentication and trust", "Descriptors and sharing") |
| The decision core and the in-kernel model | Kernel: `drivers/way/decide/`, `drivers/way/engine/`, `drivers/way/hook/` | The final choice is always in the set the caller's rule approved, also on fallback. All four schemas start in shadow authority with no model bound. The out-of-memory hook asks after the kill and cannot change the victim, the signal or the result | `sh tests/way-decide/run.sh`; `sh tests/way-hook/run.sh`; `sh tests/way-engine/run.sh`; host tests `hosttests/way-decide/`, `hosttests/way-engine/` | No benefit over the rule is claimed. The decision core is not a hook that kills tasks, changes scheduling or migrates memory (`docs/interfaces/way-decide.md`, "Contract"; `docs/interfaces/way-hook.md`, "Decision and safety") |
| AI answers | User space: `services/broker/`, `services/ask/` | With no usable provider there is no network request. A configured provider is reached only over verified TLS, only at hostnames on its allow-list, without redirects or proxies. Only the broker reads the credential. Answers are labelled as unvalidated model text. The answer route has no executor; the one action route (`ai restart`) is chosen from the person's own words and goes through the gate and a consent card | `sh tests/way-ask/run.sh`; `tests/way-ask/guest_modes.py`; `tests/way-image/ai_product_check_test.py` | No real provider has been tried. The allow-list is by hostname, not address. The terminal the owner types the key into is not a trusted path, and the owner's password is the whole gate of the setup (`docs/interfaces/way-ask.md`, "Provider configuration and credentials"; `docs/interfaces/way-ai-modes.md`, "The setup service") |
| The boot chain | Build time and firmware: `image/secureboot/`, `image/secureboot/kernel.config` | The firmware database of the Secure Boot image holds only this project's certificate, and the image carries no shim, no distributor GRUB and no MOK manager. The firmware starts a signed unified kernel image; changing its kernel, initramfs or command line invalidates the signature. The kernel forces module signatures and integrity lockdown, also on BIOS | `sh tests/way-secureboot/run.sh` (`tests/way-secureboot/refusals.sh`); `sh tests/way-recovery/run.sh uki` | The keys are test keys. Any image signed with the project key starts: there is no rollback protection. The root filesystem, `loader.conf` and the BIOS menu are not authenticated, and the BIOS path has no firmware authentication. Measured boot records what ran; it does not decide what may run. No encryption, no remote attestation (`docs/interfaces/way-secureboot.md`, "Boot chain and enforcement", "Test boundary and remaining limits") |
| What the tests are built from | Build time: `tools/check-series.sh`, `tools/publish-check.sh` | The exported kernel series rebuilds exactly the tree the project tests. The publish check refuses personal and key-shaped material in tracked files, apart from listed stand-ins | `sh tools/check-series.sh`; `sh tools/publish-check.sh`, both in `.github/workflows/host.yml` | The hosted checks boot no guest. The vendor firmware and loader digests were taken from one build machine and are not checked against the vendors' publications (`docs/interfaces/way-release.md`, "What a real release still needs") |

## What the preview must not be relied on for

The preview is a virtual-machine image for trying the system. Do not rely on it for any of the
following. Each item is a stated limit, with its source.

- **Protection on real hardware.** Nothing has run outside QEMU/KVM, and the product kernel
  is configured for virtual machines (`docs/LIMITATIONS.md`, "What runs only in virtual
  machines").
- **Protection against the machine's own root or kernel.** Root and the kernel are trusted;
  their compromise is outside the threat model (`docs/LIMITATIONS.md`, "What the system
  trusts").
- **Confining an agent you did not start through the launcher.** The kernel module refuses
  the routes in its list; files, network and resource limits are the launcher's
  (`docs/interfaces/way-lsm.md`).
- **Stopping a person from typing a secret into a look-alike.** The phrase guides the person;
  it cannot prevent the typing (`tests/way-redteam5/README.md`).
- **A trusted chord on another keyboard.** Only the virtio keyboard's receive path is
  implemented (`docs/interfaces/way-sak.md`).
- **Proof to another machine.** The audit verifier runs on the machine it checks, an
  audit-only quote does not name the kernel that wrote the history, and the TPM is software
  (`docs/interfaces/way-audit.md`; `docs/interfaces/way-auditlog.md`).
- **Keeping the audit history available.** The ring is bounded, root can delete the archive,
  and there is no rotation or remote copy (`docs/LIMITATIONS.md`, "The audit chain").
- **Release-grade signing, updates or revocation.** Everything is signed with test keys; there
  is no update mechanism and no published revocation (`docs/LIMITATIONS.md`, "Keys and
  updates").
- **An authenticated root filesystem.** Secure Boot covers the boot images and the modules,
  not the root filesystem, the services, the desktop or the provider configuration
  (`docs/interfaces/way-secureboot.md`).
- **The quality or truth of an AI answer.** Answers are unvalidated model text; no real
  provider has been tried (`docs/interfaces/way-ai-modes.md`).
- **A guarantee that a card appears.** A card can be denied, displaced or expire; the slot is
  shared by turns (`docs/interfaces/way-consent.md`, "One card, shared by turns").
- **The in-kernel model improving anything.** It is advice in shadow authority, and no benefit
  is claimed (`docs/interfaces/way-decide.md`).
- **Several people at once.** One seat with two local accounts works; concurrent seats and
  accessible trusted input do not exist (`docs/interfaces/way-seats.md`).

## How to read the evidence

- **The batteries are finite samples.** They show the cases they run, not general memory
  safety or every input (`docs/LIMITATIONS.md`, "The test evidence, and what it does not
  cover").
- **A case that did not run shows nothing, and fails its battery.** A red-team case ends in a
  verdict, in NOT APPLICABLE where the battery's `cases.toml` names why, or in NOT RUN, which
  fails the judge (`tools/redteam-verdict.py`).
- **The record of what held is on the earlier base.** The baseline record lists 621 red-team
  rows: 561 HELD, 2 OPEN, 23 NOT APPLICABLE, 35 NOT COVERED, none NOT RUN or FAILED, at the
  commits each row names. Both OPEN cases are stated limits: what an agent held before it was
  minted, and the look-alike after the trusted screen closes
  (`docs/review/baseline-earlier-base.md`, `docs/review/baseline-earlier-base.tsv`).
- **All review so far is internal.** No outside security review has taken place
  (`docs/LIMITATIONS.md`, "No review from outside the project has happened yet").

## Where to go next

- `docs/LIMITATIONS.md`: every stated limit, traced statement by statement.
- `docs/interfaces/`: the contract of each part.
- `docs/review/README.md`: the review records and what they omit.
- `SECURITY.md`: how to report a weakness. If the system enforces less than this document
  says, that is a finding.
