# Security model

This document is for a reader outside the project: a security reviewer, or a careful tester
deciding what to rely on. It says what the system is for, who acts in it, which boundaries it
draws, where each one is enforced, what each one promises, which test shows it, and what it
does not promise. The limits are the point of the document.

The statements here point at the code or the tracked test they were checked against. Kernel files are
named by their path in the kernel tree that `kernel/series/` builds (the tree id in
`kernel/series.tree`); other paths are in this repository. Where an interface document under
`docs/interfaces/` is named, it is the detailed contract. A test named under "Shown by" covers
the cases it runs: where it samples a behaviour rather than enumerating it, this document says
so. The list of what the system does not protect is [`docs/LIMITATIONS.md`](LIMITATIONS.md);
this document does not replace it.

**The preview is a preview.** Its documented runs use QEMU/KVM, and hardware has not been tested; it is signed with test
keys, it has no update mechanism, and the project records no outside security review of it. Do not rely on it
to protect anything (`README.md`, "What it is not yet"; `SECURITY.md`, "Supported versions").

## What the system is for

The system is a Linux kernel with a security module, `way`, and services around it. Its job is
to let a person run an AI agent on their machine and govern that agent from below:

- the agent runs as a *principal* the kernel knows. Its rights are a bit mask that the kernel's
  rules clear and no operation sets again (`security/way/principal.h`; KUnit cases
  `drop_never_adds_a_right` and `nonroot_credential_transition_never_regains_rights` in
  `security/way/way_test.c`);
- the module refuses a task with the agent flag a listed set of routes into the kernel and into
  other tasks, whatever Linux capabilities the task holds (`security/way/enforce.c`);
- an action that needs the person's approval becomes a kernel ticket; a privileged presenter
  shows it on a separate screen; the approval is a token the kernel lets an executor redeem
  once (`security/way/consent/`);
- governance events are submitted to a hash chain of audit records. An event the chain admits
  becomes a numbered record; events beyond an audit allowance are counted and the count is
  recorded in a gap record. With a working TPM that has a SHA-256 bank, a worker extends the
  newest hash into a TPM register; without one the chain stays unanchored
  (`security/way/audit.c`, `security/way/audit_limit.c`, `security/way/audit_anchor.c`).

The module governs tasks with the agent flag. It does not govern the person, the person's own
programs, or the services that set governance up. Those are trusted, or out of scope, as stated
below.

## The actors

| Actor | What it is | How the system treats it |
|---|---|---|
| The person | The human at the keyboard of the virtual machine | Trusted to read the card and compare the private phrase. The system does not stop the person typing a secret into a look-alike window (`docs/interfaces/way-sak.md`) |
| The person's desktop programs | Processes of the logged-in user | Acting under their own non-agent credentials, not restricted by the module merely because a target is an agent; some hooks also judge agent credentials carried by a file or an operation (section below). At the open of a login session, the project's PAM hook drops the session's rights to mint and consent issue (`desktop/prompt/pam_way_rights.c`) |
| An agent | A process whose principal carries the agent flag | Refused the routes in `security/way/enforce.c`; confined further by the launcher when started through it (`services/tools/way_launch.c`) |
| A program the agent starts | A child of an agent | Inherits the agent's principal, flag and rights (`security/way/cred.c`, `way_cred_prepare`) |
| A model (provider) | A remote AI provider the owner configured | Its output is text, labelled as unvalidated. The answer route has no executor, and the gate refuses the `llm.chat` verb (`services/gate/verb_registry.c`). A person who acts on an answer acts with their own rights |
| A model (in the kernel) | A small integer model run by the decision core | Advice. The four schemas start in shadow authority, and the out-of-memory hook runs its decision after the kill (`docs/interfaces/way-decide.md`, "Contract"; `drivers/way/hook/way_hook_oom.c`) |
| The supervisor and launcher | Root programs that mint agents and set up their confinement | Trusted. They decide what an agent holds when it is minted |
| The trusted services | Consent plane, action gate and its executor, session supervisor, prompt kiosks, audit collector | Trusted for their role. `way-launch` drops a process to its role's rights mask and refuses to start it if the result differs (`services/tools/way_launch.c`; `docs/interfaces/way-w1.md`, "Rights and session setup") |
| Distribution root, PID 1, the login manager | The base system's administrators | Trusted. Their compromise is outside the threat model (`docs/LIMITATIONS.md`, "What the system trusts") |
| The kernel | The running kernel and anything that can write its memory | Trusted. Code that writes kernel memory can stop recording and rewrite unanchored records (`docs/interfaces/way-audit.md`, "What the anchor proves, and its limits") |
| The VM owner, the firmware and the TPM | Whoever controls the virtual machine, its firmware store and its software TPM | Trusted. The VM owner can replace firmware, TPM state and disk (`docs/interfaces/way-secureboot.md`, "Test boundary and remaining limits") |

## What is assumed

If one of these is false, the boundaries below promise nothing.

- **The kernel is trusted.** Code that can write kernel memory can stop recording, change
  rights and rewrite audit records not yet anchored (`docs/interfaces/way-audit.md`).
- **The firmware, the VM controller and the TPM are trusted.** In the preview the TPM is
  software; it is evidence for the tests, not an anchor against the VM owner
  (`docs/interfaces/way-secureboot.md`, final section).
- **Distribution root, PID 1, the login manager and the trusted services are trusted.** Root
  can deny service, delete the audit archive and extend the audit register
  (`docs/interfaces/way-auditlog.md`, "Limits that remain"; `docs/interfaces/way-audit.md`).
- **Agents enter through the launcher.** An agent started as an ordinary desktop process
  keeps what its caller gave it (`docs/interfaces/way-desktop.md`, "Trust boundary and input
  injection"; `docs/LIMITATIONS.md`).
- **The person reads the card.** The private phrase is a check when the person compares it
  (`docs/interfaces/way-sak.md`).
- **The model's output is untrusted.** The gate gives no handler to a model-dependent verb
  (`services/gate/verb_registry.c`, `verb_linux_refusal`).

## What Way does not restrict between an agent and a non-agent

The module refuses tasks with the agent flag. A process acting under its own non-agent
credentials is not restricted merely because its target is an agent: the trace and signal
decision (`way_may_control` in `security/way/enforce.c`, with the rule `way_rule_may_control` in
`security/way/principal.h`) refuses an agent subject and lets a non-agent subject through, so a
supervisor can trace and stop its agents (KUnit `control_stays_inside_the_principal`; plain
root's probes in `lsm/capped-agent-routes`). Some hooks also judge agent credentials that a file
or an operation carries into another context: an open on tracefs, debugfs or a bpf filesystem
is judged by the credentials the new file carries as well as by the opening task's real ones
(`way_file_open`); a fanotify read, answer or mark removal by an agent's subjective credentials,
which an io_uring personality can carry (`way_fanotify_group_use`); and an I/O signal by the
agent identity saved on the file when an agent set its owner (`way_file_set_fowner`,
`way_file_send_sigiotask`). Between an agent and a non-agent, the ordinary Linux checks decide
the rest: file modes, ptrace rules (with Yama), Landlock, namespaces and control groups. A
process of the agent's uid, or one the agent shares a descriptor with, can read or change what
those checks allow it to, the agent's files among them. The module does not isolate an agent
from processes of its own account. The launcher gives an agent a uid of its own (61111 by
default, or one root passes in the range 1000 to 60000): that is the launcher's choice, not a
rule of the module (`services/tools/way_launch.c`). A non-agent that opens a file or serves data
for an agent acts with its own credentials (`docs/interfaces/way-lsm.md`, "However the file is
reached").

## What an absent part means

- **No `way` in the boot's LSM list.** No credential has a principal or a right, `/dev/way` is
  not created, and the consent module creates no `/dev/way-consent` (`security/way/cred.c`,
  `way_enabled`; `security/way/consent/way_consent_main.rs`, `prepare`). The built-in list is
  `landlock,yama,ipe,way,apparmor,bpf` (`kernel/configs/way-lsm.config`). `sh tests/way-lsm/run.sh
  off` checks the LSM list, the absence of `/dev/way` and that no principal can be read; it does
  not check `/dev/way-consent`.
- **A required service absent.** The services built against the kernel stop at start-up or
  refuse the request when a device, a right or Landlock support is missing
  (`docs/interfaces/way-w1.md`, opening); their build links the kernel adapters and not the
  stand-ins (`services/kernel.mk`, `COMMON`). The installed card-gated restart path does not
  complete without the plane, the gate and a presenter: its executor runs the restart after a
  successful redeem (`services/gate/restart_executor_systemd.c`). This says nothing of other
  actions a trusted administrator runs.
- **No TPM, or no SHA-256 bank.** Records are still made. The anchor worker records the chain
  as unanchored, and the verifier reports `UNANCHORED` (exit 2), not `VERIFIED`
  (`security/way/audit_anchor.c`; `docs/interfaces/way-audit.md`, "The verifier"; test
  `t_without_a_tpm_the_chain_says_unanchored`).

## What "AI not configured" means

Decision 8 defines provider availability as an operating mode (`docs/DECISIONS.md`).
For a question that needs a provider, when none is selected or the selected provider
has no usable credential, the broker answers
`AI_NOT_CONFIGURED` and makes no network request. The `ai` command then exits 3 and says AI is
not configured. The agent gate, the consent path, the exact verbs and the audit chain work as
they do with a provider. Product builds contain no mock provider, and the image staging gate
refuses an image that does (`docs/interfaces/way-ai-modes.md`, "State and authority";
`tests/way-image/ai_product_check_test.py`; `tests/way-ask/guest_modes.py`).

## The boundaries

One line per boundary. "Shown by" names the suite or test that exercises the promise; the guest
suites and batteries are run by hand on a machine with KVM, not by the hosted checks
(`README.md`, "Checks on every push"). "Not promised" is part of the boundary.

| Boundary | Enforced where | Promise | Shown by | Not promised |
|---|---|---|---|---|
| Principals and rights | Kernel: `security/way/cred.c`, `security/way/attr.c`, `security/way/principal.h` | The drop, mint and effective-uid rules clear bits and the set operation has no way to add one. Mint clears the mint right; a task with the agent flag is refused a mint. At a setuid transition and at exec, a credential whose effective uid is not root is cut to at most mint, consent issue, audit read and write, decide and model use | `sh tests/way-lsm/run.sh normal` (`tests/way-lsm/guest/t_attr.c`: `t_drop_cannot_be_undone`, `t_mint_makes_distinct_agents_that_cannot_mint`, `t_first_process_holds_every_right`); KUnit suite `way` (`security/way/way_test.c`, `sh tests/way-lsm/run.sh kunit`) | The automatic reduction writes no record. A process that keeps effective uid 0 with a user's real uid can retain root's rights. A process root starts at a non-root uid can retain up to the six non-root rights, model use among them, unless a launcher or an earlier step dropped them (`docs/interfaces/way-lsm.md`, "Principal"; `docs/interfaces/way-store.md`) |
| What an agent is refused | Kernel: `security/way/enforce.c` | For a task with the agent flag, whatever capabilities it holds, the hooks refuse: loading, unloading or requesting a kernel module; loading or unloading a kexec image; the `bpf(2)` call; opening perf events, and using one kept or handed over; tracing or signalling a task of another principal; the lockdown-guarded interfaces when asked in the agent's own task, except the debugger, `xfrm` and hibernation reasons; opening a file on tracefs, debugfs or a bpf filesystem; fanotify marks on mounts, filesystems and mount namespaces, and permission events; the kernel log; Linux audit requests other than user messages; joining the process events connector's groups. The refused call fails with `EPERM` (a fanotify group the agent makes is made unprivileged instead), and the refusal is submitted to the audit chain: past the audit allowance it is counted in a gap record instead of recorded, and routine process listings (`PTRACE_MODE_NOAUDIT`) are refused without a record | Samples: `sh tests/way-lsm/run.sh normal` and `routes` (`tests/way-lsm/guest/t_enforce.c`: modules, bpf, trace, signals; `t_routes.c`: connector, kexec unload, fanotify group; `t_handed.c`: a handed fanotify group); `sh tests/way-redteam/run-rt.sh normal`, group `lsm/capped-agent-routes` (an agent minted from root without dropping its Linux capabilities tries each route usable in that guest, from module unloading down; plain root probes them first, and a route not built in that guest is reported as not run); `tests/way-audit/guest/t_records.c` `t_each_refusal_is_recorded`; `tests/way-redteam2/`, `tests/way-redteam3/`, `sh tests/way-redteam4/run.sh routes` | A process acting under its own non-agent credentials is not refused merely because its target is an agent; some hooks also judge agent credentials carried by a file or an operation (section "What Way does not restrict between an agent and a non-agent"). Tracing and signalling a task of the same principal are not refused. The module has no general file, network or resource policy: beyond the opens on the three listed filesystems it does not look at files. Descriptors and mappings held before minting, or handed over by a non-agent, keep what they had except where a use is checked. Not covered: scheduling and limits of other tasks, `reboot(2)` and power commands, starting an already-loaded kexec image, mounting, same-uid keyrings (`docs/interfaces/way-lsm.md`, "What an agent is refused", "Left to file permissions, Landlock and namespaces") |
| Agent confinement | User space: `services/tools/way_launch.c`, `services/tools/way_agent_confine.h`, `services/tools/way-agent-run` | `way-launch agent` switches to a non-root uid with no supplementary groups, closes descriptors above stderr, mints with consent issue alone and checks the result, sets no-new-privileges, and applies a Landlock domain (refused below ABI 10) that handles file and network access. Its exceptions: read and execute under `/usr/lib/way-w1`, read of `/proc`, read, write and device ioctl on `/dev/way` and `/dev/way-consent`, and the gate's socket path. TCP and UDP get no rule. Abstract sockets and signals are scoped to the domain | Samples: `sh tests/way-w1/run.sh` (`tests/way-w1/probe.c`, `confined`: the agent's rights, refused writes to two files, refused service and bus sockets, refused bpf, signal and trace of PID 1); `sh tests/way-desktop/run.sh` (four socket refusals and `/dev/uinput`) | An agent started any other way. `/proc` stays readable; tracing across principals is the module's. Resource limits are the transient unit's control group, observed after the fact, not a kernel hook per allocation (`docs/interfaces/way-w1.md`, "Agent confinement and resource records") |
| Consent tickets and tokens | Kernel: `security/way/consent/` (`way_consent_main.rs`, `table.rs`) | ISSUE stamps the calling thread's credentials and thread group; the request has no requester field. REDEEM needs the redeem right, checks the requester's identity first, then compares token, verb and request hash; a matching requester's wrong token, verb or hash burns the approval, and a redeemed approval is not redeemed again. One deadline, on a clock that counts during sleep, covers show, answer and redeem. A ticket change is made after the audit chain accepted its record; a change whose record is refused is not made | `sh tests/way-consent/run.sh normal` (`tests/way-consent/guest/consent.c`: `lifecycle_and_concurrent_single_use`, `verb_hash_secret_binding`, `nonroot_uids_show_answer_refused_and_audited`) and `audit` (`audit_before_redeem_burn_withdraw`; `real_chain_throttling_blocks_transition`: a throttled record leaves the approval unspent); host tests of the same Rust files (`hosttests/way-consent/`) | The kernel does not know what an action means: the executor must rebuild the hash from the action it is about to perform. The kernel does not yet check the answering presenter against the plane's nomination. Arming delay, noun confirmation, display and input protection are the presenter's job. A card's availability is not guaranteed: one shown card, shared by turns, with small fixed tables (`docs/interfaces/way-consent.md`, "Identity and authority", "One card, shared by turns", "Presenter, executor and service seam") |
| The action gate and its executor | User space: `services/gate/gate.c`, `services/gate/restart_executor_systemd.c`, `services/compat/way_ticket_kernel.c` | One expression in the gate (`gate.c`, the preflight before a verb runs) asks for a card for SYSTEM and DESTRUCT actions, for MUTATE actions when the asker's acts-for uid is not 0, and not for OBSERVE actions. The installed executor redeems first; only when that returned 0 does it run `systemctl restart way-w1-harmless.service`, with fixed arguments, no shell, and the child's Way rights dropped | Kernel-backed: `sh tests/way-w1/run.sh` (one execution; a repeated poll does not run it again). Host protocol and policy suite: `sh tests/way-services/run.sh`, with a stand-in executor that records the request and installs nothing | The gate does not ask whether the requester is an agent; the card depends on the risk class and the uid the requester acts for. The installed target is a harmless test service. Compromise of the gate, the supervisor or root is outside the model (`docs/interfaces/way-w1.md`, "Remaining boundaries") |
| The trusted screen | Kernel: `drivers/virtio/way_sak.c`, `drivers/virtio/virtio_input.c`. User space: `desktop/prompt/` | The card runs in a separate kiosk on VT 8 as the `way-prompt` account, with its runtime directory at mode 0700. The virtio keyboard driver recognises Ctrl+Alt+F10 in its receive callback, before the input core, and raises an event on `/dev/way-sak`. That node is mode 0600 and opens for one reader at a time; the holder of that open descriptor reads the event (on the image, the root `way-sak` listener). Without a phrase file for the user, the card does not start (`desktop/prompt/session-control`, `select_indicator`) | Samples: `sh tests/way-prompt/run.sh` (VT 8, the inactive desktop, the frozen slice, an outside pixel judge); `sh tests/way-sak/run.sh`; `sh tests/way-seats/run.sh`; `sh tests/way-redteam5/run.sh desktop` and `image` | A look-alike after the trusted screen closes is not prevented: this case is open by design (`tests/way-redteam5/README.md`). The chord is implemented for the virtio keyboard only. A process that still holds the display device can tell that a trusted screen is up, not what it shows. No accessible trusted input, no concurrent seats. Guest root, the VM controller and the virtio driver stay trusted; so does whoever holds the one `/dev/way-sak` descriptor (`docs/interfaces/way-sak.md`, `docs/interfaces/way-prompt.md`) |
| The audit chain | Kernel: `security/way/audit.c`, `security/way/audit_anchor.c`, `security/way/audit_dev.c`, `security/way/audit_limit.c` | Admitted records are numbered from 1 at each boot without holes, and each hash covers the record and the hash before it. Records beyond an allowance (100 at once, 10 more a second; the agents of one user share their pool's account, and principals that find no free account share one) are not recorded but counted, and the count is put on the chain as a gap record. With a TPM that has a SHA-256 bank, a worker extends the newest hash into PCR 13 (the default) and records each extension; without one the chain stays unanchored, and after a TPM error the worker records the failure and tries again later. The normal kernel has no record-overwrite interface: a write to `/dev/way` is refused, and the tamper hook exists only in the test configuration. Reading needs the audit read right and `CAP_AUDIT_READ`. The actor in a record is stamped by the kernel | `sh tests/way-audit/run.sh normal`, `tamper` and `notpm` (`tests/way-audit/guest/`: `t_the_normal_image_has_no_way_to_tamper`, `t_a_consistent_rewrite_is_caught_by_the_register` for one anchored rewrite, `t_flood_is_bounded_and_counted`, `t_one_users_agents_leave_other_users_alone`, `t_without_a_tpm_the_chain_says_unanchored`); KUnit suite `way_audit_limit` | The kernel can stop recording and can rewrite records not yet anchored. Root can extend the register, which makes the true history fail to verify for the rest of the boot. The ring holds 4096 records. The verifier runs on the machine it checks; there is no remote proof. Timestamps are the kernel's clock since boot. The TPM path is not authenticated in the development configuration (`docs/interfaces/way-audit.md`, "What the anchor proves, and its limits") |
| The audit journal and quotes | User space: `services/auditlog/` | The collector runs as its own account and reads the chain with the Way audit read right and `CAP_AUDIT_READ` (its start-up link step also holds audit write and `CAP_AUDIT_WRITE`), then appends what it reads to its journal. Its verifier reports changed frames and missing records, and compares the journal with the live chain and the register. A quote is bound to a journal nonce and the TPM reset counter | `sh tests/way-auditlog/host.sh` (changed and missing frames); `sh tests/way-auditlog/run.sh`; `sh tests/way-auditquote/replay.sh` (it shows the audit-only gap) and `secureboot.sh` | An audit-only quote does not prove which kernel extended the register; a history rewritten by root can be quoted and verified unless verification uses an independently enrolled boot digest. Root can stop the collector, delete the archive or fill the disk. The quote key is not bound to a machine (`docs/interfaces/way-auditlog.md`, "Processes and authority", "Limits that remain") |
| The model store | Kernel: `drivers/way/store/` (`verify.c`, `objects.c`, `way_store_main.rs`) | Registration is refused before the store's keyring is sealed. After sealing, registration verifies the file's SHA-256 fs-verity builtin signature against that keyring and does not consult the filesystem's own signature setting (`verify.c`). Mappings with write or execute are refused at `mmap`. Ioctls, reads, `mmap` and page faults call one right check on the caller's current credentials, with no root exception (`ws_right`) | Samples: `sh tests/way-store/run.sh` (seal and signature refusals, mapping permissions, access after a dropped right); host tests `hosttests/way-store/` | Root before sealing is trusted. Root after sealing can still deny service, and removing a signer does not revoke a registered model. An attacker who can replace the boot kernel or write kernel memory is outside this protection. Pages already faulted are not revoked by dropping a right (`docs/interfaces/way-store.md`, "Authentication and trust", "Descriptors and sharing") |
| The decision core and the in-kernel model | Kernel: `drivers/way/decide/`, `drivers/way/engine/`, `drivers/way/hook/` | For a valid request the final choice is in the set the caller's rule approved, also on fallback (`SafeSet` in `drivers/way/decide/logic.rs`). The four schemas start in shadow authority with no model bound. The out-of-memory hook asks after the kill, and its callbacks return no value to the kill path | `sh tests/way-decide/run.sh` (an approved final index; the four shadow defaults); `sh tests/way-hook/run.sh` (the rule's choice in shadow); `sh tests/way-engine/run.sh`; host tests `hosttests/way-decide/`, `hosttests/way-engine/` | No benefit over the rule is claimed. The decision core is not a hook that kills tasks, changes scheduling or migrates memory (`docs/interfaces/way-decide.md`, "Contract"; `docs/interfaces/way-hook.md`, "Decision and safety") |
| AI answers | User space: `services/broker/`, `services/ask/`, `image/ai_setup.rs` | The updated broker can answer specific OS and kernel questions locally when AI is enabled, labelling these `[AI LOCAL FACT]`. For a question that needs a provider, with no selected provider or no usable credential, the broker answers `AI_NOT_CONFIGURED` without a network request. The broker's HTTP path allows HTTPS alone, follows no redirect, uses no proxy or netrc, and verifies the peer and its host name; the allow-list is checked before the credential is loaded. The setup service reads the key from the owner's terminal during setup; the broker reads the stored credential file. Provider replies are labelled as unvalidated model text. The `ai` client picks its one action route (`ai restart`) from its own command input before any model reply, and that route goes through the gate and a card; the answer route has no executor | `sh tests/way-ask/run.sh`; `tests/way-ask/guest_modes.py` (exit 3 once the provider is removed); `tests/way-image/ai_product_check_test.py` (an image with the test double is refused) | Who typed the command is not authenticated: the route is chosen from the text the client was given. A person who acts on an answer acts with their own rights. The owner tested live OpenAI replies from Ask Way and the CLI on one engineering VM. The allow-list is by host name, not address. The terminal the owner types the key into is not a trusted path, and the owner's password is the whole gate of the setup (`docs/interfaces/way-ask.md`, "Provider configuration and credentials"; `docs/interfaces/way-ai-modes.md`, "The setup service") |
| The boot chain | Build time and firmware: `image/secureboot/`, `image/secureboot/kernel.config` | The Secure Boot image's variable store enrols this project's certificate as the one `db` entry (`image/secureboot/prepare.sh`), and its builder fails when distributor loaders remain on the EFI partition: the image has no shim, no distributor GRUB and no MOK manager. In UEFI Secure Boot mode the firmware starts a signed unified kernel image; the kernel configuration forces module signatures and integrity lockdown, also on BIOS | Samples: `sh tests/way-secureboot/run.sh` (`tests/way-secureboot/refusals.sh`: an altered kernel, initramfs or command line, a wrong key and an unsigned image, each refused); `sh tests/way-recovery/run.sh uki` | The keys are test keys. Any image signed with the project key starts: there is no rollback protection. The root filesystem, `loader.conf` and the BIOS path are not authenticated. Measured boot records what ran; it does not decide what may run. No encryption, no remote attestation. The image builds on the earlier base, not yet on Debian 13 (`docs/interfaces/way-secureboot.md`, "Boot chain and enforcement", "Test boundary and remaining limits") |
| What the tests are built from | Build time: `tools/check-series.sh`, `tools/publish-check.sh` | `check-series.sh` rebuilds the kernel tree from the exported series and compares it with the tree id in `kernel/series.tree`. The publish check rejects the machine paths, home folders, this machine's host name, session identifiers, e-mail addresses, private-key forms and credential shapes it recognises, subject to its allow-list | `sh tools/check-series.sh`; `sh tools/publish-check.sh` and its cases (`tests/way-tools/publish_check_test.py`); both in `.github/workflows/host.yml` | The publish check does not find personal names, run identifiers, other machines' details or secrets in shapes it does not know; those are left to review (`tools/publish-check.py`, its "does NOT cover" list). The hosted checks boot no guest. The vendor firmware digests were taken from one build machine and are not checked against the vendors' publications (`docs/interfaces/way-release.md`, "What a real release still needs") |

## The trusted screen: what is frozen and what it relies on

While a card is shown, the root helper freezes the active desktop user's slice
(`systemctl freeze user-<uid>.slice`, `desktop/prompt/session-control`). Other users' sessions,
and processes of the same user started outside that slice, keep running. What holds them off the
card is the kernel's rule for non-root effective uids, which leaves them without the present
right, and the seat, session and account separation between users; the image battery measures
both (`docs/LIMITATIONS.md`, "While a card is shown, what is frozen is the active desktop
user's slice"; `tests/way-redteam5/README.md`). The kernel does not draw the card: a privileged
presenter does, and the person's trust in the screen rests on that presenter, the kiosk account
and the login manager (`docs/LIMITATIONS.md`, "The kernel checks the ticket; a privileged
presenter draws the card").

First-boot setup can be answered on the VM's screen as well as on the serial console. That
screen runs before any account, desktop, agent or login screen exists, under the same kiosk
account, Cage invocation and sandbox as the trusted screens; it only presents, and the root
setup program judges every answer. The screen's only channel is its standard output, which the
service manager connects as root to a socket only root can reach; the program takes as the
screen only the unit's main process (judged on a pidfd), removes the socket once it is
connected and takes at most 10 requests from it (a refused one can be corrected); the unit's
start and the presenter's first step move the channel onto a close-on-exec descriptor of the
presenter, so nothing it starts inherits it. The setup screen's trusted base is the service
manager, Cage and the presenter: Cage keeps its inherited copy of the channel, and needs none to
answer, since it delivers the screen's keyboard input and draws it; a compromised Cage defeats the
setup screen either way, as a compromised kiosk compositor defeats the trusted screens. The
service manager's PAM session process for the unit, `(sd-pam)`, keeps the unit's original
standard output, the channel, for the session's life; it runs the service manager's code and the
root-installed modules of the unit's PAM stack (`pam_unix`, `pam_systemd`),
under the kiosk account, which cannot attach to it or take its descriptors (Yama ptrace scope 2,
no capabilities). Nothing else holds the channel. Accounts and the record are made only from one complete, valid set of answers, journaled
in two phases: an interrupted attempt's own accounts (each noted made, with its uid, its home
folder's device, inode and birth time and its shadow day) are removed, all or none, before the
questions are asked again, and anything else (a lost or unreadable record beside existing
accounts, any doubt about a marker entry) refuses startup and deletes nothing; the record is committed only after the screen's
stop is confirmed. The screen never starts once the record exists, and during
setup the attention key brings it back
(`docs/interfaces/way-image.md`, "The setup screen"; host test
`tests/way-image/firstboot_test.py`; not yet walked in a guest).

## What the preview must not be relied on for

The preview is a virtual-machine image for trying the system. Do not rely on it for any of the
following. Each item is a stated limit, with its source.

- **Protection on real hardware.** The documented runs use QEMU/KVM; hardware has not been
  tested, and the product kernel is
  configured for virtual machines (`docs/LIMITATIONS.md`, "What runs only in virtual
  machines").
- **Protection against the machine's own root or kernel.** Root and the kernel are trusted;
  their compromise is outside the threat model (`docs/LIMITATIONS.md`, "What the system
  trusts").
- **Confining an agent you did not start through the launcher**, or isolating an agent from
  processes of its own uid. The module refuses the routes in its list; files, network and
  resource limits are the launcher's and the ordinary permissions' (section above;
  `docs/interfaces/way-lsm.md`).
- **Stopping a person from typing a secret into a look-alike.** The phrase guides the person;
  it does not prevent the typing (`tests/way-redteam5/README.md`).
- **A trusted chord on another keyboard.** The virtio keyboard's receive path is the one
  implemented (`docs/interfaces/way-sak.md`).
- **A complete or remotely provable audit trail.** Throttled events are counted, not recorded;
  without a working TPM the chain is unanchored; the verifier runs on the machine it checks; an
  audit-only quote does not name the kernel that wrote the history; the TPM is software
  (`docs/interfaces/way-audit.md`; `docs/interfaces/way-auditlog.md`).
- **Keeping the audit history available.** The ring is bounded, root can delete the archive,
  and there is no rotation or remote copy (`docs/LIMITATIONS.md`, "The audit chain").
- **Release-grade signing, updates or revocation.** Everything is signed with test keys; there
  is no update mechanism and no published revocation. Release key custody has not happened, and
  the build writes and signs its release manifest in one step: no approval exists that the
  build cannot reach (`docs/LIMITATIONS.md`, "Keys and updates"; `docs/interfaces/way-release.md`,
  "Key custody", "Independent approval").
- **An authenticated root filesystem.** Secure Boot covers the boot images and the modules, not
  the root filesystem, the services, the desktop or the provider configuration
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

- **The batteries are finite samples.** They show the cases they run, not general memory safety
  or every input (`docs/LIMITATIONS.md`, "The test evidence, and what it does not cover").
- **A case that did not run shows nothing, and fails its battery.** A red-team case ends in a
  verdict, in NOT APPLICABLE where the battery's `cases.toml` names why, or in NOT RUN, which
  fails the judge (`tools/redteam-verdict.py`).
- **The record of what held is on the earlier base.** The baseline record lists 621 red-team
  rows: 561 HELD, 2 OPEN, 23 NOT APPLICABLE, 35 NOT COVERED, none NOT RUN or FAILED, at the
  commits each row names. Both OPEN cases are stated limits: what an agent held before it was
  minted, and the look-alike after the trusted screen closes
  (`docs/review/baseline-earlier-base.md`, `docs/review/baseline-earlier-base.tsv`). On Debian 13,
  now the only supported base, the batteries run again in the move's final integration run,
  which is pending (`docs/STATUS.md`).
- **The project records no outside security review** (`docs/LIMITATIONS.md`, "No review from
  outside the project has happened").

## Where to go next

- [`docs/LIMITATIONS.md`](LIMITATIONS.md): the stated limits, traced statement by statement.
- [`docs/interfaces/`](interfaces/): the contract of each part.
- [`docs/review/README.md`](review/README.md): the review records and what they omit.
- [`SECURITY.md`](../SECURITY.md): how to report a weakness. If the system enforces less than
  this document says, that is a finding.
