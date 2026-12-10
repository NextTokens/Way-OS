# Status

Short and current. The plan is `PLAN.md`; the road to the first release is `ROADMAP.md`; this
file says where the work stands.

## Toward the first release

WayLinux is preparing an Alpha preview for virtual machines. Public release and
physical-hardware testing are still ahead. See [project decisions](DECISIONS.md)
for the publication plan and choice of base distribution.

### What the live provider test showed

On December 9, 2026, the owner reported receiving live OpenAI replies in both
Ask Way (**Super+/**) and the `ai` command on the engineering VM with longer-key
support. Both displayed `[AI MODEL/UNVALIDATED]`. This completes the live-provider
part of the Alpha setup test on that VM. Automated tests continue to use a local
stand-in. The owner also received an inaccurate explanation of the audit result.
Use `way-audit-check` for the verdict, anchor and reported gaps. A passing chain
check does not establish the integrity of ordinary files. [Audit evidence and its limits](preview-guide.md#check-the-audit-chain-and-its-limits)

The earlier engineering build used fixed phrases to select local tools and facts.
Its December 10 assistant acceptance **failed**. The observed guest values were
real, but the software had selected the route before asking a model. That test
could not establish that a model chose a tool or read the guest. Testing also
found repetitive sharing and execution prompts, fragile word-based approvals
and poor editing and interruption behavior. The corrected interaction is
described below. The earlier verdict remains failed. [Terminal assistance](#interactive-terminal-assistance)

### Proposed AI work for the desktop

The first three priorities are local OS facts, readable audit and action receipts,
and a read-only file plan. The table gives a way to test each proposal. Signed
model packs, model licensing and general intent routing remain separate release
work. [Goal 4](ROADMAP.md#goal-4-ai-that-ships)

| User question or task | Acceptance check |
|---|---|
| What OS and kernel am I running? | Ask the model to identify the guest. Observe the tool the model proposed, the approved command and its real output. Compare with the guest’s OS and running-kernel data. Without a provider, expect no proposed command or measured fact. |
| What did the audit check establish? | Explain the actual verifier verdict, the scope of the chain, the available TPM anchor and any gaps. Show an incomplete example alongside a verified one. Checking file contents requires separate evidence. |
| What did my agent actually do? | Show the current user a request, its consent decision and the observed outcome. Distinguish approval from a completed operation. For denial or expiry, show whether the state stayed unchanged or remains unknown. |
| How would you organize this folder? | Let the user select a folder and preview each proposed source, destination and collision locally, with no write or transmission of names. The current gate refuses `fs.write` and `fs.mkdir`. For a later move, consent would identify the specific paths and use the user’s own rights. A file added after preview must stay untouched. Undo must restore eligible unchanged moves and report any paths it skips. |
| Is this VM ready? | Report what the guest can observe about its trusted keyboard and TPM. Distinguish AI disabled, missing configuration, offline operation and provider status. Give one next step, and show uncertainty when the guest cannot check a condition. |
| Am I asking a question, authorizing an action or reading a partial answer? | Label the question and action routes accurately. Keep the approval indicator consistent with the typed confirmation. Tell the reader when a known limit cut the reply and distinguish that from a provider-reported stop or an unknown cause. |

#### From an English question to an OS operation

The first product slice used fixed phrases to select four local reads. It is
retained below as engineering history. Current free-form questions go to the
provider. In `ai --assist`, the model proposes how to inspect the machine and
the user approves the visible command. Directly named reports such as
`way-pressure` and `way-diagnose way-w1-harmless` remain useful offline.
A broader question such as “Why was my action blocked?” would need an observed
user-visible decision and reason. Keep logs local until the user chooses
specific evidence to share. Routing to privileged OS operations remains separate.

Three offline KVM boots checked the first implementation on an engineering
image (SHA-256 `6e18f51b106393e0d62a43d5c2eda50fc01126f42beffdc3b7d8097b1e5e189b`).
With AI enabled, the terminal returned all four local observations, and GNOME
Ask Way showed a one-second CPU sample of 3% executing and 97% idle. With AI
disabled, all four requests were refused. A separate test made only the sample
service fail. The diagnosis reported the recorded `203/EXEC` result, suggested
checking the launcher and left the service failed. All three stopped kernel
journals passed their whole-log checks. [Installed check](../tests/way-ask/installed_commands.py)

The next engineering image changed just the installed diagnostic helper
(SHA-256 of the disk `cde28859234c0d2038385b8fd99dcdebe64c02a88ed7ab3f1bb171a9426d142f`).
Three more offline KVM boots repeated the four reads, opt-out, service-failure
check and stopped-journal checks. GNOME Ask Way showed 2% CPU executing over
one second. The optional model explanation previewed its exact question in a
foreground terminal. Declining kept it local. Typing `SEND` without a configured
provider returned the configuration error. A separate local HTTPS stand-in
received the previewed question only after confirmation and returned a reply
labelled `[AI MODEL/UNVALIDATED]`. The earlier live OpenAI test covered ordinary
questions. [What is shared](PRIVACY.md)

Next, show a proposed change before requesting authority. For “Mount this USB
read-only”, clarify which device and destination the user means. Show current
ownership, mount state, required privilege and the exact intended change. Bind
consent to that plan. Recheck the device and destination immediately before the
operation. Stop if the device disconnected, became busy or was mounted elsewhere.
Check the resulting mount and options before reporting success.

Later, requests such as “Deploy this service in a container” or “Upgrade this
system” need a plan with named inputs, versions, dependencies, required rights
and irreversible steps. Privileged changes need registered operations with
explicit authority for each step. A changed plan needs fresh consent. On
failure, stop dependent work, record each observed outcome and
recheck uncertain steps before any retry. Offer undo only for changes that can
still be reversed. Report partial upgrades and steps that need human recovery.

#### Interactive terminal assistance

With `ai --assist`, describe a task in a foreground terminal. Every free-form
request requires a model proposal. For a question about the machine, review the
tool the model selected and inspect its actual output before accepting an answer.
A live provider, recorded model reply and developer fixture are different
sources of evidence.

The default `together` mode shows the working folder and up to three
ordinary-account commands. One yes/no decision covers the exact displayed
plan. Choose `each` for individual review or editing. A failure stops the
remaining steps, and earlier changes can persist. A separate yes/no question
controls provider sharing. `always` remembers typed requests only. Evidence
and clarification require a fresh send decision. Users can change the sharing
choice or interrupt with Ctrl+C.

**Corrected engineering run on December 10.** On the installed test disk
(SHA-256 `da1a3e71d17a263c7c78edafa3a1d5805ba8502e4dea893e801e6fb241cd8ffb`),
a live AGY Opus model reached through the test HTTPS relay proposed `uptime`, `nproc`
and `top` for the original CPU question. The tester approved the displayed
commands and the guest supplied the measurements. A paraphrase received a different proposal. On another task the
model selected `ed`, which was absent. Its exit status of 127 stopped the plan.
In a separate disposable session a labelled replay reproduced that failure;
the user chose one error line to share and the provider proposed a new plan.
The trace check matched its three commands against the displayed approvals,
execution receipts and expected file contents. The group run needed that recovery.
An individual-review run used a model-proposed Python command directly. Three
successful installed command traces passed the checker available for that build.
That version matched saved proposals, displayed commands, receipts and final file maps.
On rechecking all three with the updated checker, each reports **PARTIAL**.
They lack the newer directional approval and scope evidence. The unsuccessful
first plan remains in the record. [Acceptance evidence format](../tests/way-assist/check_trace.py)

**Execution scope and evidence.** A later engineering image (SHA-256
`9cbc9abf7ed072d633509237c041eea5785dd4f1ed9eb01efbe2f5053400da7b`)
labels ordinary-account access and isolated read-only inspection before approval.
In installed tests, a retry after declining or after a failed inspection kept
the selected scope. Isolated inspection and both ordinary review modes each
produced a **COMPLETE (live)** trace. The checker matched the captured provider
response, command display, approval input, runner scope, independently collected
file inventories and the expected observation. Its live label also requires a
matching provider record. It relies on the operator who collected those records.

The installed verifier also kept a tester-supplied expected line out of the
provider request. The first model-proposed measurement did not produce that
exact line. A different measurement matched it, and a deliberately different
expectation produced a mismatch. Those verdicts describe one comparison each.

The runner rechecks the owner's AI and automation choices before each
approved shell command.
Version 2 recovery receipts record command hashes, times, execution scope and
exit status. Version 1 receipts remain readable without an execution scope. After a crash, an
unfinished step can already have changed a file. You can ask for a fresh
verification and inspect the result before deciding whether to retry.
[How to use the terminal](preview-guide.md#work-on-a-task-in-terminal) · [Privacy](PRIVACY.md#interactive-terminal-sessions)

An independent reviewer chose two tasks after the engineering image was
frozen (SHA-256 `b8149db187100d52f6e53c395f4f65685e15fe354b75bc4a3e2df82ec634ce58`).
The enabled VM diagnosed a sample backup log and copied and edited a test
configuration. File checks matched the expected contents. Extra comparison
commands proposed by the model returned exit 1. The assistant stopped and
returned control. A separately approved read-only check found the expected
configuration line. Another run approved just the copy and left the edit for
later. Editing a batch reset its approvals. When the second step failed, the
first copy remained. The reviewer also exercised guided editing and declining,
returned from a manual shell, and opened the exact entered goal from GNOME
with **Ctrl+Enter**. Five local receipts recorded the runs.

The installed broker sent six approved prompts (five distinct) to a local
HTTPS test endpoint. It replayed model replies generated for the frozen
prompts. On a separate first boot with AI and automation disabled, the
proposal was refused and the requested test file was never created. Both guests shut down cleanly and
passed their complete stopped-kernel-journal checks. These observations apply
to this engineering image.

A subsequent engineering image (SHA-256
`4a67e789a4e70eef6a904a6b59a275429adeeaa8078a93487233084d8ede5aa3`)
passed five independently selected tasks, including the two above and a
service-restart count chosen after the final source freeze. The original
files used for inspection kept their exact bytes. The files the reviewer
authorized the assistant to change matched the expected contents. Two
separate checks confirmed specific outcomes. GNOME passed the entered goal
with **Ctrl+Enter**, and eight private receipts recorded the terminal work.
Both the enabled and opted-out guests powered off cleanly, returned exit 0
from the audit check and passed the complete stopped-kernel-journal checks.

The repeatable task runs replayed model responses at a test endpoint. In a
separate live test, the installed broker sent one confirmed synthetic prompt
over HTTPS to an external model through a private test relay. A proposal
appeared in the terminal in about eight seconds. The reviewer declined it,
so the proposed command did not run. Outcome checks remain necessary for
each new task.

**Failed earlier assistant acceptance.** The shorter prompts were tested in two installed KVM guests using an
engineering overlay (SHA-256
`ed4dfc84ad2df1064ff2eab5368d6cbe6a2719043864377311b8df040dfbfa9c`)
over the `4a67e789…` image. With AI enabled and no external network,
the assistant reported WayLinux 0.1 Preview and kernel `7.3.4-way+`
directly, and a separately chosen OS question also stayed local. Those
queries made zero provider requests. They exercised a local phrase catalog. The complete acceptance for this build failed the model-selection requirement, including the separately observed file workflow below.

For a new task changing two files, the reviewer compared the whole resulting
directory with its expected contents. The comparison passed with one approval
for the displayed plan, after switching the same plan to individual review,
and in a fresh session that remembered individual review. Each run submitted
one confirmed request to the local test endpoint. On a separate opted-out
first boot, the local question and model request were both refused. Both
guests passed their complete stopped-kernel-journal checks.

#### Where AI can help inside WayOS and the kernel

**“Why is my computer slow?”** The new read-only pressure helper shows the Linux
kernel's 10-, 60- and 300-second rolling averages for CPU, memory and I/O stalls.
It labels unavailable values and shows whether recent pressure rose or fell.
These system-wide counters cannot identify an app or explain an earlier
incident. The agentic variant also detects a rising memory-pressure threshold.
Its runbook audit records steps and results. A future session assistant would
need bounded, timestamped samples and separately labelled counters from the
user's workload when readable. Test false attributions under known loads and
compare foreground input latency with sampling on and off.
[Pressure helper](../image/guest/way-pressure) · [Agentic watcher](../services/agentic/main.rs)

| Proposed use | Acceptance check |
|---|---|
| “Find the document about my warranty.” | Search a user-selected folder offline. Cite matching files and excerpts. After deletion or revoked access, exclude stale hits and cached excerpts. This needs a new local index. |
| “Did my failed service recover?” | Show the current user’s approved runbook, consent decision, execution result and observed service state. Respect cooldown and invocation limits. After a timeout, check the outcome before offering another restart. Test denial and an unknown result. [Sample runbook](../services/agentic/examples/restart-failed-service.run) |
| “Which local action did I mean?” | Suggest a registered action and its arguments offline. Ask for clarification on ambiguity. Test clear, ambiguous and unsupported requests, with zero changes before consent. The current restart route uses an exact grammar. [AI modes](interfaces/way-ai-modes.md) |
| “Can my local model fit?” | Compare model size, owner charges and reclaimable cache with store limits. Rebuild purged buffers from their source or report insufficient memory. Test repeated reclaim and separate owners. Login drops `MODEL_USE`, so this needs a scoped service. CPU sharing has guest evidence. GPU and NPU sharing need hardware tests. [Model store](interfaces/way-store.md) |

**Existing kernel inference.** The standard Debian image loads the integer,
fixed-point engine and decision modules and builds in the CPU model store.
Four decision schemas default to shadow mode with no model bound. The optional
out-of-memory hook scores samples after Linux chooses a victim. It is disabled
in the standard kernel. The experimental scheduler scorer increased median
wake-up lateness from 63 to 1,320 microseconds on the recorded workload.
[Module setup](../image/debian/root.sh) · [Engine](interfaces/way-engine.md) · [OOM comparison](interfaces/way-hook.md) · [Scheduler measurements](interfaces/way-sched.md)

A compositor could compare which eligible window in the user's session should
receive focus after the current window closes. Start with `FOCUS` predictions
in shadow mode. Preserve normal focus if the model is absent or abstains. This
needs compositor integration and scoped access. Free text and provider calls
belong in user space. Permissions and consent govern actions. [Decision schemas](interfaces/way-decide.md)

#### If a file operation goes wrong

The proposed organizer starts with a local preview. Keep names and contents on
the device by default. For a later move feature, freeze the selected items and
destinations at preview. Begin with same-filesystem moves. At execution, skip
new files, symlinks, changed paths and occupied destinations. Never overwrite.
After a permission or space error, cancellation or interruption, report each
item as moved, skipped, failed or awaiting verification, with a reason.

Record intent before each move. After a crash between moving and recording its
result, check both paths and identities. Repeating recovery must leave the same
state. Leave ambiguous items for the user. Undo only unchanged moves with a
free original name. Test reuse of that name, loss of access, a missing source,
disk full, a crash in the recording gap and an in-place edit that preserves both
inode and size. The current gate refuses generic file writes and directory
creation. [File-operation boundary](interfaces/way-agentic.md)

### Earlier engineering builds and preview walks

On December 6, 2026, two clean *Debian* builders produced the same 1,873,018,880-byte
Secure Boot disk. Its SHA-256 is
`da67f5e893c5823a776e1e024afa64c4bcec393721bfe07216659219e6d7487d`.
The builders ran on one physical host, each with a fresh writable guest disk. Both
used the same pinned inputs, disposable test certificate and kernel binary. The
compiler guest had verified the kernel commit against all 66 published patches
before building. The full container bytes, virtual disk contents, six companion
files, 812 package versions and 21 guest-built programs matched. The build-path
scan passed on the finished image and its original payload directory.
[Frozen source and kernel pin](https://github.com/NextTokens/Way-OS/blob/4bd9631fa3646baf4b98a76de1bb4143b5b23880/kernel/series.commit)

An engineering reader verified the signed packet from the second builder and
installed it onto a blank 12 GiB disk. The installed sectors matched the source
image. Secure Boot and kernel integrity lockdown were active. The virtual TPM's
PCR 11 matched the independent prediction from the signed kernel image.

At 640 × 480, the reader completed graphical setup, logged in and recalled the
full enrolled phrase on the trusted attention screen. The phrase appeared on both
consent cards. The card refused a mistyped service name. After correction,
approval restarted the test service once. Denial preserved its invocation ID.
The audit verifier checked 105 records with zero gaps. The same GNOME session
locked and unlocked successfully.

| Stopped guest | Journal records | Kernel records | Missed in transfer | Last record | Warning check |
| --- | ---: | ---: | ---: | ---: | --- |
| Installed WayLinux preview | 2,415 | 659 | 0 | 429.172 s | Passed |
| Supporting Debian VM | 1,066 | 543 | 0 | 494.263 s | Failed |

The supporting VM reported six startup messages about disk power management,
missing wireless regulatory data and an audit backlog. Its kernel reported
one lost audit event. The installed preview showed no display timeout. A previous
run with the maintained graphics kernel also reached 429 seconds without a
timeout. The cause of the earlier timeout at 351 seconds remains open.

A separate copy of the installed disk booted with an unprivileged metadata
observer. During graphical setup it recorded the status reply directory as
`root:way-prompt` with mode `0750` and the regular reply file with mode `0640`
and the same owner and group. The live result matched the stopped journal.
The observer inspected file metadata only.

An earlier engineering reader also confirmed that the installer refused an
altered download. The disk and signature used in these checks are test artifacts.

Two clean Debian builders also reproduced the standard BIOS/GRUB disk from
the same frozen source. They used a separately compiled standard kernel with
14 unsigned modules. The full 1,814,102,016-byte disk has SHA-256
`3f64283ab429aa2239816332633c40f9359be6f12ddd356afb4cd482807a4f68`.
The disk contents, build manifest, portable checksum file, 812 package versions
and 21 guest-built programs matched. Each builder had its own Linux boot ID
and stopped normally. Both ran on the same physical host.

An engineering reader installed the standard disk on a blank 12 GiB target
and verified its sectors against the source. The graphical setup screen appeared
at 1280 × 800. The reader completed setup and signed in through GDM to an
active Wayland session. With only loopback networking and no provider configured,
the installed CLI explained how to set up a provider and returned exit code 3.
The stopped product journal passed its warning check. It contained 1,854 records,
including 581 kernel records, with zero missed in transfer.

A second installation confirmed the full setup form and GNOME Activities overview
at 1280 × 800. The first captured frame measured 720 × 400. The setup form
appeared after the display resized. The stopped product journal passed with 1,859 records, including
580 kernel records, and zero missed in transfer.

Before the standard desktop check, the supporting Debian 13 VM booted once
without a WayLinux disk attached. Its stopped journal contained 1,022 records,
including 535 kernel records. All 535 reached the journal reader. The warning
check failed on two disk power-management messages, missing wireless regulatory
data and two audit messages. The kernel reported one lost audit event.
The supporting VM that hosted the desktop checks recorded the same five startup
warnings. Its journal delivered all 549 kernel records among 1,110 total.

The BIOS and Secure Boot engineering disks shared their partition identifiers
and root UUID. The revised recovery tool refused the BIOS disk as a source
for repairing a Secure Boot installation. With the matching source, it restored
a damaged boot area on a disposable copy. All virtual sectors matched the
original Secure Boot image, including the complete 11,267,997,696-byte root
partition. [Recovery guide](preview-recovery.md)

Two normal boots of disposable installed Secure Boot media from the frozen
source used the same writable firmware variables. When only the current unified
kernel image was absent, EFI firmware fell back to the signed previous EFI file.
After an ordinary user on the supporting Debian VM ran the published boot-chain
repair at `0a5103cf`, the boot, EFI and BIOS partition digests matched the
original and all 11,267,997,696 bytes of the stopped installed root stayed
unchanged. Firmware then selected the restored current EFI file normally. Secure
Boot and kernel integrity lockdown were active in both boots, and each reached
normal graphical firstboot without account input. Their independent stopped
journals delivered 1,147 total records on fallback and 1,130 after repair,
including all 643 kernel records in each boot with zero missed. These boot
observations used a disposable engineering certificate and are separate from the
earlier desktop and account tests. The supporting Debian VM shut down normally.
Its separate journal check failed on five startup records, including one lost
audit event.

An offline inspection of both engineering disks found empty provider directories
and no preconfigured account setup. The three installed answer programs matched
across the disks and contained none of the known mock-provider or test-credential
markers. Both images had automatic login disabled in GDM and ordinary login
prompts on the local and serial consoles. All eleven checked test-fixture paths
were absent. These findings cover the two engineering disks from the frozen source.

Two Debian builders also completed the agentic disk at the newer checksum-recipe
revision `f9a28f7e`. Each portable checksum verified its own disk after relocation.
Both staging manifests, 812 installed package versions and 23 guest-built program
digests matched. The disks differed by 92 bytes across 12 GiB of virtual contents.
All differences were in the initial rate-accounting file. The installer had
recorded the build VM's boot identity and the checksum of that record.
[Packaging source](https://github.com/NextTokens/Way-OS/tree/f9a28f7e3676c2dedeabc20887604c552a308386)

The installer now writes the same initial accounting file in each fresh image.
A focused test produced two byte-identical files, then verified that the first
load recorded the running system's own boot identity and preserved all three
unused counters. Repeated initialization preserved existing files.

At hosted revision `eeb7bd84`, two clean Debian builders then reproduced the
complete 1,826,422,784-byte agentic disk (`way-agentic.qcow2`, 12 GiB virtual
size) with SHA-256
`81bb2972037f497b9d14c1147b7b790747878f020030e8884a3a49e8f91a560d`. Each builder
ran from a separate full checkout on the same physical host, had its own
observed Linux boot ID, stopped normally and reused the prebuilt standard
kernel (`98a11927`, 14 unsigned modules) compiled at `4bd9631f` after verifying
unchanged kernel-build inputs. Whole container bytes, virtual disk contents,
both staging manifests, all 812 installed package versions, all 23 guest-built
program digests, the initial rate-accounting file (`rates.v1`) and both
basename-only `SHA256SUMS` files matched identically. Each disk and its
checksum file also passed `sha256sum --strict --check` after relocation into a
separate directory. This package-only engineering pair ran zero product boots and
does not establish release readiness.
[Corrected agentic source](https://github.com/NextTokens/Way-OS/tree/eeb7bd84fa283ac47fa7fada5c81c7f101bc88ac)

An offline native host build-path scan (`tests/way-reprobuild/check.py`) passed
on the reproduced `eeb7bd84` Debian BIOS/GRUB agentic `qcow2` disk
(`1,826,422,784` bytes, 12 GiB virtual size), the shared `98a11927` standard
kernel output (`bzImage`, `vmlinux`, embedded `IKCONFIG` and 14 unsigned
modules) and the verified 266-file Debian guest-build stage. The official
checker reported `kernel_images=2`, `modules=14`, `staged_elf=0`, `image=1`,
`expanded=2` (`initrd.img-7.3.4-way+` and `vmlinuz-7.3.4-way+`),
`installed_kernels=1`, `uki_kernels=0` and `reader_min_margin_s=178.5`. Both
builders' stages were byte-identical and passed `image/packages/check.py
--payload` with zero standalone staged ELF binaries because all 23 tracked
programs compile inside the Debian builder guest.

A supplemental native scan checked genuine host identity, workspace paths, both
A and B builder checkout, home, scratch, output and boot-identity strings, and
shared kernel-compiler paths across all 16 kernel files, embedded `IKCONFIG`,
all 266 staged files, the 12 GiB virtual disk, both expanded boot artifacts and
all 23 installed guest-built ELF binaries extracted individually by inode
(`agentd`, `wayconsent`, `wayagent`, `wayagent-cli`, `way-session`,
`way-launch`, `way-quota-record`, `way-auditlog`, `pam_way_rights.so`,
`way-prompt`, `way-prompt-failure`, `no-xwayland.so`, `way-sak-listener`,
`way-phrase`, `way-firstboot`, `way-ai-setup`, `way-ai-setup-client`,
`way-audit-verify`, `wayllm-broker`, `way-askd`, `ai`, `way-agentic` and
`console-drain`). Zero host, workspace, kernel-compiler or A/B builder
identifiers appeared anywhere.

The supplemental audit also probed five fixed in-guest factory paths and exited
non-zero with six matches across two fixed guest strings. The literal
`/way/payload` appeared once in `/usr/lib/way-agentic/way-agentic` and at the
matching raw disk offset, matching the tracked image-provisioning check for
`/way/payload/agentic.manifest` in `services/agentic/main.rs`. All other 22
guest-built ELF binaries had zero hits across all patterns. The fixed guest
kernel build path `/var/tmp/way-kbuild` appeared in DWARF debug sections of the
shared `98a11927` Rust kernel objects (`vmlinux`, `way_engine.ko`,
`way_decide.ko` and the installed copies of those two modules on disk), with
zero hits in `bzImage`, `/boot/vmlinuz-7.3.4-way+`, the 12 C modules or any of
the 23 user-space ELF binaries. Zero hits occurred for
`/var/tmp/way-guest-build`, `/var/tmp/way-target` or `/way/results`.

Forensic attribution on those baseline `98a11927` kernel binaries and the
`eeb7bd84` agentic disk confirmed that `/way/payload/agentic.manifest` in
`services/agentic/main.rs` is an intentional installer-mode safeguard (left
unchanged) and traced all four `/var/tmp/way-kbuild` matches (plus companion
`/usr/src/rustc-1.96.0/library/core/...` DWARF entries) to upstream Linux 7.3.4
out-of-tree Kbuild appending `--remap-path-scope=macro` under `rustc >= 1.96`.
That global scope limits `KRUSTFLAGS` prefix maps to macros (`.rodata`), leaving
raw paths in Rust `.debug_str` and `.debug_line`, and `rustc` rejects a
duplicate `--remap-path-scope`. `tools/build-kernel.sh` now passes GNU Make
`--eval=KBUILD_RUSTFLAGS:=$(filter-out --remap-path-scope=macro,$(KBUILD_RUSTFLAGS))`
in `kmake()` to strip only Kbuild's macro-only scope in recursive sub-makes
without overriding Makefile `rustflags-remove-y` assignments, other scopes,
kernel/module flags or earlier-compiler behavior (`rustc 1.93.1`). Focused
checks against unmodified pinned Linux 7.3.4 Kbuild Makefiles and matched Debian
`rustc 1.96.0` confirmed RED/GREEN DWARF remapping to `/src`, `/build` and
`/rust/library`, two-folder byte identity on core and module fixtures, and
preservation of local `rustflags-remove-y` and `rustflags-y` settings
(`tests/way-reprobuild/selftest.py` keeps portable stub coverage by default plus
explicit `--rust-debug-remap` real-Kbuild/compiler verification). The earlier
`98a11927` kernel artifacts and `eeb7bd84` disk remain preserved as pre-fix
baselines.

At hosted revision `a1d404fe`, a genuine Debian builder guest then completed a
fresh full rebuild of the standard unsigned `7.3.4-way+` image kernel from the
same 66-patch `98a11927` kernel tree (`12aec08103ae8d628f8ae3d9ff1c1c0a191576ed`)
and identical standard `.config`
(`1a97c90c1eaa0f0fc3af0a72b0b2c410783d4add65e96e62de918c41472ad94e`) using the
matched 27-package Debian compiler layer (`rustc-web 1.96.0+dfsg1-1~deb13u1+b1`,
`rust-web-src 1.96.0+dfsg1-1~deb13u1`, `gcc 4:14.2.0-1`, `bindgen 0.71.1-6` and
`dwarves 1.30-1`). The rebuilt 23-file output (`.way-guest-manifest` SHA-256
`abc650a93bc2de0c978486ddf206ebebc1735d389ce1417b1407cc4439513c99`, 14 unsigned
`.ko` modules and zero signed modules) produced `arch/x86/boot/bzImage` SHA-256
`a5ee6b8d70454f1b0bcabdd5f59df04cd556137d9afcdb48c0268cf57eb6f049` (19,514,368
bytes, compared to pre-fix baseline
`21b8e04241786e2c140e04450d224822691cc92956b764b119dbe31a5ebd3748`), `vmlinux`
SHA-256 `34a20890be48f574e6e95ce107a20c1eb36c00bf64e80af4b03305568cb5b5cc`
(508,945,808 bytes) and updated digests on the two Rust modules
(`drivers/way/engine/way_engine.ko`
`5a4b0a21f25f419444907d16860439ef611cccc52851951b0c6b983cc9d079a4` and
`drivers/way/decide/way_decide.ko`
`7c894e692feed61534ea8fbf2030b444f882eb9807cdb261c02472f31640ce32`). All 12
C-only module hashes, `.config`, `Module.symvers` and `System.map` matched the
pre-fix standard baseline identically. Post-build DWARF auditing and independent
readback across all 16 kernel and module files confirmed `/var/tmp/way-kbuild`
UTF-8 hits dropped from baseline 36 in `vmlinux`, 9 in `way_engine.ko` and 10 in
`way_decide.ko` (55 total) to 0 across UTF-8 and alternate encodings (`UTF-16LE`,
`UTF-16BE` and `UTF-32LE`), and `/usr/src/rustc-1.96.0` (and `/usr/src/rustc`)
UTF-8 hits dropped from baseline 71 in `vmlinux`, 14 in `way_engine.ko` and 13
in `way_decide.ko` (98 total) to 0 across all encodings. Across all 7 Rust
compile units (5 in `vmlinux` among 3,199 total CUs and 1 each in
`way_engine.ko` and `way_decide.ko` among 47 total module CUs), non-neutral
`DW_TAG_compile_unit` attributes fell from 14 to 0 and non-neutral `.debug_line`
directories fell from 99 to 0, leaving only neutral `/src`, `/build` and
`/rust/library` debug roots. The stock kernel-only offline path scanner
(`tests/way-reprobuild/check.py` kernel helpers) and supplemental kernel path
check passed across all 16 files and 151,100 bytes of embedded `IKCONFIG`. This
verified output is a single standard unsigned Debian image kernel build,
consumed as the shared kernel input by the remapped-kernel Debian image pair
below.
[Rebuilt kernel source](https://github.com/NextTokens/Way-OS/tree/a1d404fecbb520b85f978caf8684b5492af3e2c0)

Consuming that exact rebuilt standard unsigned kernel at hosted revision
`a1d404fe` (tree `55d55ede41baa314402c52fd94b4ee897b58e05f`), two clean Debian
packaging builders then reproduced the complete 1,826,422,784-byte
`way-agentic.qcow2` disk (12,884,901,888-byte / 12 GiB virtual size) with
SHA-256 `1a2e1a29cdd68c5074f424140de28a68e4ec8f513d26e490967dad23d8773ee5`
(distinct from the earlier pre-fix `eeb7bd84` control disk `81bb2972...`). Both
builders ran sequentially from separate full checkouts on one physical host
using the pinned 2026-11-18 Debian archive snapshot (3 signed indexes)
and sharing that single newly compiled `a1d404fe` standard kernel (`bzImage`
`a5ee6b8d...`, 14 unsigned modules). Each builder recorded a distinct observed
stopped-journal Linux boot ID and stopped normally (`status=0`,
`tail=shutdown`). Whole container bytes (`cmp`), full virtual disk sectors
(`qemu-img compare -U`), the stopped ext4 root hash tree
(`2596ecf39126affdb28a11917967ffb51ba0a22fd26e2891b97fef52dcd46763`), both
basename-only `SHA256SUMS` files
(`9c196854df8f10f4bdc8c3b0c994aa9ccc11b69fb67ec2beb1dd84e0169bada3`), both
build-local staging manifests (`builder/manifest`
`f17762c4f2a00bfa5d06411edc3dd54a8cd5a2ec674ded6b3b945d922cdcbc8a` and
`builder/agentic.manifest`
`f1deb56291c2877cfffdf4a9ca51a26237417e045dbd149bb44898941f371968`), all 812
installed Debian package versions
(`3a20a504562189ed7b79c9d199fe2c01a807375055aeeb3d162fe368950c52aa`), all 23
guest-built program digests (`/etc/way/guest-built`
`2bd49e636a059f294fd447808679b95bfed046a9a38eb016ecd334c893b7a747`) and the
factory rate-accounting file `/var/lib/way-agentic/rates.v1`
(`ff306ad31809621d39ebf07f3f091bd113029bb2102d0aaa85e648dd4be42ba8`, mode
`0600`) matched identically. Inside both stopped disks,
`/boot/vmlinuz-7.3.4-way+` matched the rebuilt `a1d404fe` `bzImage`, all 14
installed `.ko` modules (including `way_engine.ko` and `way_decide.ko`, zero
signed modules) matched the `a1d404fe` kernel output and the expected immutable
runtime manifest at `/etc/way/agentic-manifest` matched staged
`builder/agentic.manifest` byte-for-byte. Each disk and checksum file passed
`sha256sum --strict --check SHA256SUMS` in place, in relocated temporary
directories and after moving each pair into a separate directory with originals
absent. Native offline build-path scanning on these new outputs produced a
mixed verdict. Unmodified `tests/way-reprobuild/check.py` passed
(`kernel_images=2`, `modules=14`, `staged_elf=0`, `image=1`, `expanded=2`
covering `initrd.img-7.3.4-way+` and `vmlinuz-7.3.4-way+`,
`installed_kernels=1`, `uki_kernels=0`, `reader_min_margin_s=178.5`) and both
identical 266-file stages passed `image/packages/check.py --payload`. A
supplemental native scan across all 16 kernel files, embedded `IKCONFIG`, all
266 staged files, the 12 GiB virtual disk, both expanded boot artifacts and all
23 extracted guest-built ELF binaries found zero host, workspace,
kernel-compiler or A/B builder identifiers, zero hits for `/var/tmp/way-kbuild`
(down from 55 in the baseline kernel and 19 on the baseline `81bb2972` disk to
0 across kernel and disk), zero hits for `/usr/src/rustc-1.96.0` (down from 98
in the baseline kernel to 0) and zero hits for `/var/tmp/way-guest-build`,
`/var/tmp/way-target` or `/way/results`. The intentional
`/way/payload/agentic.manifest` installer-mode guard in
`services/agentic/main.rs` matched once in `/usr/lib/way-agentic/way-agentic`
`.rodata` and once at the corresponding raw-disk byte offset, separate from the
installed immutable runtime manifest path `/etc/way/agentic-manifest` and from
build-local staging paths. The supplemental broad `/usr/src/rustc` prefix probe
reported seven finding records (distinct from seven host leaks or seven string
occurrences) and zero hits in the 16 rebuilt kernel files, `IKCONFIG`, expanded
boot artifacts or 17 C guest-built ELFs: six installed Rust user-space
guest-built executables (`way-auditlog`, `way-prompt`, `way-sak-listener`,
`way-firstboot`, `way-ai-setup` and `way-agentic`, 756 occurrences across
`.rodata`, `.debug_line` and `.debug_str` with sampled paths under
`/usr/src/rustc-1.85.1/library/...`) and one raw-disk finding record (1,202
total occurrences sampling `/usr/src/rustc-1.85.1/library/...` and
`/usr/src/rustc-1.85.0/library/...`, distinct from the former
`/usr/src/rustc-1.96.0` kernel compiler root). Subsequent December 6 stopped-disk
tracing and controlled compiler provenance verification under pinned Debian
`rustc 1.85.1+dfsg1-1+deb13u1` and `libstd-rust-dev 1.85.1+dfsg1-1+deb13u1`
accounted for all 1,202 raw-disk occurrences across 12 installed user-space
files with zero unaccounted hits and classified them as upstream precompiled
Debian Rust standard-library and package strings with no WayLinux project
defect: 756 `/usr/src/rustc-1.85.1` occurrences in the six guest-built Rust
executables originate in Debian's prebuilt `.rlib` objects and pre-remapped
`lib.rmeta` spans (leaving downstream stable `rustc --remap-path-prefix`
byte-identical in controlled object-only and linked builds, with `rust-src`
absent and WayLinux source paths cleanly remapped to `/waylinux/...`), and 446
`.rodata` occurrences (241 `/usr/src/rustc-1.85.1` and 205
`/usr/src/rustc-1.85.0`) reside in six precompiled upstream Debian 13 packages
(`librsvg2-2`, `librsvg2-common`, `librav1e0.7`, `libgstreamer1.0-0`,
`libmozjs-128-0` and `sqv`, already attributed in
`image/debian/THIRD-PARTY-NOTICES.tsv`). The seven broad `/usr/src/rustc`
finding records remain visible in the supplemental scan by design alongside
zero hits for `/var/tmp/way-kbuild`, `/usr/src/rustc-1.96.0` and host or
builder paths, and no project source patch is warranted for precompiled
standard-library strings. This package-only engineering pair ran on one
physical host sharing one newly compiled standard kernel with zero product
boots and does not establish cross-host reproducibility, product boot proof,
release signing, outside-reader reinstallation or public release readiness.
[Remapped pair source](https://github.com/NextTokens/Way-OS/tree/a1d404fecbb520b85f978caf8684b5492af3e2c0)

In follow-on offline release-tooling verification against this reproduced
unsigned `a1d404fe` agentic Debian BIOS/GRUB disk (`way-agentic.qcow2`,
`1,826,422,784` bytes, `12` GiB virtual size, SHA-256
`1a2e1a29cdd68c5074f424140de28a68e4ec8f513d26e490967dad23d8773ee5`, commit epoch
`1796604043`), unmodified `tools/sbom.py --image` (`generate` and `verify`,
default and `--strict-policy`) succeeded cleanly at hosted revisions `42bda4df`
and `1f9f1920` with byte-identical results and no code changes. With pinned
`tests/way-sources/pins/SOURCES-INDEX.tsv`, `--strict-policy` produced the
deterministic `839`-package, `840`-relationship SPDX 2.3 inventory (`619,488`
bytes, SHA-256
`017b57fb7a0ba5381dc496f0a6fa04abd3e9fd033ebeed9e3de1534c0dcc33e5`), and
disk-only mode without `--source-index` passed at `436,630` bytes (SHA-256
`11190c49d70704ef6cff31372a757fbd43084e088289b340c87774561ae8c9bd`). Direct
stopped-disk inspection and `image/packages/check.py --base debian --agentic`
proved that the disk contains all `23` guest-built programs (adding
`/usr/lib/way-agentic/way-agentic` `4173e5cb...` and
`/usr/lib/way-agentic/console-drain` `54268d84...` beside the `21` shared
standard programs), staged `/usr/lib/way-w1/way-agent-run` (`be360254...`), all
`27` agentic runtime files including `/etc/way/agentic-manifest` (`f1deb562...`)
and factory `/var/lib/way-agentic/rates.v1` (`ff306ad3...`), unsigned
`/boot/vmlinuz-7.3.4-way+` (`a5ee6b8d...`) and `14` unsigned `.ko` modules, all
`812` installed packages and copyright notices, `26` common licences, and `549`
single-group BIOS Debian source pairs across `1,741` local pool files. This
offline stopped-disk inventory ran zero product boots. Publishing this source
record remains distinct from generating a public download, and agentic
product-boot proof, a signed `a1d404fe` preview packet, a matching signed source
bundle, and release readiness remain open.
[Agentic source](https://github.com/NextTokens/Way-OS/tree/a1d404fecbb520b85f978caf8684b5492af3e2c0) · [Licensing and SBOM](LICENSING.md)

On December 6, 2026, a second independent Debian builder guest at hosted
revision `a1d404fe` (tree `55d55ede41baa314402c52fd94b4ee897b58e05f`) compiled
the standard unsigned `7.3.4-way+` image kernel from a separate clean checkout
and reproduced all 23 manifest deliverables byte-for-byte against the earlier
first `a1d404fe` kernel build (`552,269,704` bytes per build across separate
regular `nlink=1` files and distinct inodes). Both sequential QEMU builder runs
executed on one physical host using the pinned 27-package Debian compiler layer
(`rustc-web 1.96.0+dfsg1-1~deb13u1+b1`, `gcc 4:14.2.0-1`, `bindgen 0.71.1-6`
and `dwarves 1.30-1`) and independently reconstructed the 66-patch `98a11927`
kernel tree (`12aec08103ae8d628f8ae3d9ff1c1c0a191576ed`) from
`linux-7.3.4.tar.xz` with the six standard config fragments. Separate VM
incarnations separated by more than two hours produced distinct per-boot
`WAY-INIT` and `WAY-KMSG-END` hand-over commitments, distinct serial logs and
normal guest completions (`WAY-TEST exit=0`, `status=0`, `tail=console`, QEMU
exit `0`), with a stopped-journal Linux boot ID observed read-only after exit
on the second builder (zero retained journal bytes and no stopped-journal boot
ID captured on the earlier first build). Both outputs passed
`tools/kernel-guest-verify.sh --guest` and `--boot` and matched across
`.way-guest-manifest`
(`abc650a93bc2de0c978486ddf206ebebc1735d389ce1417b1407cc4439513c99`), `.config`
(`1a97c90c1eaa0f0fc3af0a72b0b2c410783d4add65e96e62de918c41472ad94e`),
`arch/x86/boot/bzImage`
(`a5ee6b8d70454f1b0bcabdd5f59df04cd556137d9afcdb48c0268cf57eb6f049`), `vmlinux`
(`34a20890be48f574e6e95ce107a20c1eb36c00bf64e80af4b03305568cb5b5cc`), all 14
unsigned `.ko` modules (zero signed modules, matching `NT_GNU_BUILD_ID` across
all 15 ELFs) and all six canonical metadata files (`Module.symvers`,
`System.map`, `include/config/kernel.release`, `modules.builtin`,
`modules.builtin.modinfo` and `modules.order`). Post-build ELF DWARF auditing,
`tests/way-reprobuild/check.py` kernel checks (stock and supplemental) and
multi-encoding binary readback on the second build passed with zero
`/var/tmp/way-kbuild`, `/usr/src/rustc-1.96.0`, `/usr/src/rustc`, host or
builder-path hits across all 16 binaries and 151,100 bytes of embedded
`IKCONFIG`. Outside the 23 deterministic deliverables, only three host-local
metadata files (`.way-fragments`, `.way-guest-built` fragment path prefixes and
`.way-stamp`) differed across checkouts because `tools/kernel-variant.sh` and
`tools/build-kernel-guest.sh` record and hash the absolute checkout root for
the six fragments (all 27 `tool` lines, 4 `compiler` lines, kernel commit/tree,
builder-disk and boot-kernel records, relative fragment paths and digests, and
recomputed normalized relative stamp matched identically). This establishes
same-host repeat determinism across two independent Debian builder guests using
one compiler layer and does not establish cross-host, cross-hardware or
independent-bootstrap kernel reproducibility, product boot proof, release
signing or public release readiness. Cross-host and independent-bootstrap
builds, product boot testing, release signing and full release-candidate
verification across variants remain open.
[Second standard kernel source](https://github.com/NextTokens/Way-OS/tree/a1d404fecbb520b85f978caf8684b5492af3e2c0)

On December 7, 2026, two separate Debian packaging VMs on one host built the
standard BIOS/GRUB image (`way-test.qcow2`) from source `a1d404fe`, each using
a `7.3.4-way+` standard kernel compiled in its own Debian kernel VM. Both
builds produced the same 1,814,102,016-byte disk (12 GiB virtual size, SHA-256
`7aa4e0c23df20414a83d3b72930129a7f3bedc76109bb90a116013881031c57c`). Full disk
bytes, virtual sectors, relocated checksum verification, and the installed
contents matched across all 812 Debian packages, 21 guest-built programs, and
14 unsigned kernel modules.

The offline build-path check passed on both kernel and image pairs with zero
host or kernel build paths. A broader scan found 1,127 `/usr/src/rustc`
strings across 11 installed files, all traced on this disk to Debian's
prebuilt Rust toolchain: 681 (`rustc-1.85.1`) from its prebuilt standard
library linked into five guest-built Rust programs, and 446 (241
`rustc-1.85.1` and 205 `rustc-1.85.0`) in six unmodified Debian 13 packages
(`librsvg2-2`, `librsvg2-common`, `librav1e0.7`, `libgstreamer1.0-0`,
`libmozjs-128-0`, and `sqv`).

In a follow-on offline BIOS/GRUB QEMU/KVM run over a disposable overlay backed
by this verified disk, `Linux 7.3.4-way+` completed graphical first-boot setup
(AI answers enabled, agents disabled, one standard local account), signed in at
the branded GDM greeter to a `1280x800` Wayland desktop with loopback-only
networking and unconfigured offline `ai` exit 3, and powered down cleanly. A
return boot on the same disposable disk confirmed persisted setup without
re-prompting, signed back in at GDM to the Wayland desktop, and powered down
cleanly. Read-only stopped-disk inspection verified both boots (`1,898` and
`1,812` journal records, `580` and `579` kernel records, zero missed messages,
clean ext4 unmount, intact `/boot/vmlinuz-7.3.4-way+`, and unchanged backing
SHA-256). In a separate offline blank-disk install check with no VM boot,
relocated unsigned checksum verification and `image/install.py` installed this
12 GiB virtual disk onto a fresh blank 12 GiB standalone `qcow2` target (exit
0), leaving the read-only source unchanged and passing six fail-closed refusal
checks. The installed standalone container (`1,814,822,912` bytes, SHA-256
`543da71667befcd8d395adbe5260033d07fee954464a29ecbd3c1b79e2711ddb`) differs in
container bytes from the pristine `1,814,102,016`-byte source, passed
`qemu-img check` with zero errors, and matched all guest-visible disk contents
under `qemu-img compare` (`Images are identical.`). These unsigned engineering
checks remain distinct from a downloaded signed preview or first independent
external reader, and independent-host builds and release signing remain open.
[Standard pair source](https://github.com/NextTokens/Way-OS/tree/a1d404fecbb520b85f978caf8684b5492af3e2c0)

On December 7, 2026, an offline BIOS/GRUB QEMU/KVM engineering VM check over a
disposable overlay backed by this same frozen `a1d404fe` standard disk
(`way-test.qcow2`, `1,814,102,016` bytes, SHA-256
`7aa4e0c23df20414a83d3b72930129a7f3bedc76109bb90a116013881031c57c`,
`Linux 7.3.4-way+`) exercised the optional second local account flow. Using the
virtio keyboard on the `1280x800` setup screen, the check created the owner and
a disposable second local account (AI enabled, agents disabled), selected the
second account at the branded two-user GDM greeter, and completed the ordinary
administrator-enforced first-login password-change prompts (`Current password`,
`New password`, `Retype new password`) with a replacement password.
The second account entered an authenticated Wayland GNOME session (loopback
only, zero providers, offline `ai` exit 3), logged out cleanly to GDM, signed
back in with the replacement password to a second distinct authenticated
Wayland session without a second password-change prompt, and powered down
cleanly. Read-only stopped-disk inspection verified `2,617` journal records
(`585` kernel records, zero missed, warning check passed), independent PAM
expired-password and password-change records, two opened and two closed GDM
sessions, clean ext4 unmount, private `0700` home directories (second account
in `way-prompt-desktop` only, outside `adm` and `sudo`), unchanged
`/etc/way/image-manifest` and `/boot/vmlinuz-7.3.4-way+`, and unchanged backing
SHA-256. Provider setup, second-account trusted-attention or consent-card
flows, Secure Boot, physical hardware, and external guide-only acceptance from
a downloadable signed preview remain open.
[Standard pair source](https://github.com/NextTokens/Way-OS/tree/a1d404fecbb520b85f978caf8684b5492af3e2c0) · [First-use guide](preview-guide.md)

On December 7, 2026, offline installation-media provenance verification was
added in `tools/verify-debian-installer.py` (reusing
`tools/instance/debian/keyring.py`, `tools/check-sources.py`, and `sqv`/`gpgv`,
tested by `tests/way-tools/debian_installer_verify_test.py` across 21 offline
unit and ISO-9660 cases plus 7 fail-closed official negative controls). Against
the repository's pinned `debian/trixie` 13.7 archive `InRelease`
(`0584fba32e13e0ab8285fb16c27adea1ec03a73669c18702821094fd6ca86675`) and
`main/binary-all/Packages.xz`, the verifier authenticated `debian-keyring`
`2025.07.26` (`b201fc51...`) and `debian-role-keys.pgp` (`f8d80199...`),
isolated the Debian CD signing key
(`DF9B9C49EAA9298432589D76DA87E80D6294BE9B`, 525-byte RSA-4096 primary
public-key packet body SHA-256 `0382a83c...`, cross-checked across pinned
`debian-keyring`, `salsa.debian.org`, and `www.debian.org/CD/verify`), verified
detached signatures on official Debian 13.7.0 `SHA512SUMS` (`5ecd51ef...`) and
`SHA256SUMS` (`de6d320c...`) alongside archive-signed
`main/installer-amd64/20250803+deb13u7/images/SHA256SUMS` (`80,699` bytes,
`640` entries, `31a1a4fc...`), and verified the complete `792,723,456`-byte
official `debian-13.7.0-amd64-netinst.iso` (SHA-512 `ef04d027...`, SHA-256
`a7ef94ac2fb9a7fec454552abd629b7cc9d5155c886165a45649f5ce6167e355`, ISO-9660
volume ID `Debian 13.7.0 amd64 n`, `387,072` blocks of `2,048` bytes). Both
full `--iso` and `--metadata-only` modes passed offline, with `--metadata-only`
explicitly recording `iso_bytes_verified=false` and both modes recording
`builder_root_installed_and_verified=false`. This increment covers offline
media verification only, keeping the default Debian cloud engineering builder
intact per Decision 17. Native installation of a clean builder disk from the
verified signed ISO and a subsequent fresh-root WayLinux image build remain
open.
[Instance and media verification](interfaces/way-instance.md)

In a follow-on offline pilot on December 7, 2026, the authentic unmodified
`debian-13.7.0-amd64-netinst.iso` (`792,723,456` bytes, SHA-256
`a7ef94ac2fb9a7fec454552abd629b7cc9d5155c886165a45649f5ce6167e355`) installed
cleanly from signed Debian media with networking disabled (`firmware=never`)
onto a fresh 12 GiB virtual target disk (`exit 0`). A second offline boot
started the freshly installed target directly through its installed GRUB
(`Debian GNU/Linux 13`, `13.7`, kernel `6.12.107+deb13-amd64`, loopback-only
networking, `0` active APT sources), completed ordinary user authentication
with disposable in-memory credentials (no passwordless serial autologin and
no SSH host keys), and powered off cleanly (`exit 0`, clean `ext4` journal).
Stopped-disk readback (`tools/readback.py` and `tools/release/ext4.py`)
verified a complete closed-image manifest of `199` installed packages pinned
to verified ISO `main` (manifest SHA-256
`ac0846e04480a6fad353f86fda19ac97aa01700850974f1216e91554b63cd3c6`, `0`
unpinned, forbidden, missing, or mismatched packages), `/boot/vmlinuz-6.12.107+deb13-amd64`
matching the ISO and archive pin (`2b2358b3...`), and retained project input
and public certificate pins (`/usr/share/keyrings/debian-archive-keyring.pgp`
SHA-256 `506b815c...` extracting the pinned Debian archive key `04B54C3C...`
and security key `5E04A1E3...` via `tools/instance/debian/keyring.py`, with
`python3.13`, `sqv`, and `binfmt_misc` present). The native validator
returned `PASS` (`0` errors, `0` warnings). In the follow-on builder preparation
run, that authentic `199`-package Debian `13.7.0` pristine disk (`736,755,712`
bytes, SHA-256
`7bde9aea1dbc69e5b9e317c93844ec88c2979636655e9a452561ea7961c9d3c4`) was retained
read-only, and its independently verified thin prepared WayLinux builder layer
(`10,092,544` bytes, SHA-256
`4da7e2a3b1fea96cd08d64715f18c864d8b8e780680bed62faf63737c8a4ee6f`) booted
cleanly offline, completed ordinary user login and `sudo` authentication with
disposable in-memory credentials (no passwordless serial autologin and no SSH
host private keys), enabled the WayLinux builder units
(`way-builder-net.service`, `way-modules.service`, and `way-payload.service`),
shut down cleanly (`exit 0`, clean `ext4` journal), and passed closed-disk
readback (`PASS`, `0` errors) with its read-only pristine backing provenance
verified unchanged. From the pinned public WayLinux checkout, normal
`--stage-only` staging and staged payload packing and independent readback
(`51,380,224` bytes, SHA-256
`3b42a60f89678c487a2de2ac69fc995d196d1a2585bc7bbe07ee64dfb35fce90`) also passed.
In a follow-on native product build on December 7, 2026, that immutable
read-only `199`-package Debian `13.7.0` pristine basis and its authenticated
prepared builder layer (explicitly disabling installer leftover `TrustCDROM`,
keeping regular signed package archive checks intact, mirroring standard-runner
payload permissions, and passing all signed Debian archive pins for the pinned
`2026-11-18` snapshot) built a standard BIOS/GRUB WayLinux product disk on
engineering candidate `eb782c5f` plus pinned kernel source `98a11927` (`7.3.4-way+`,
346 test and injection options off, all 406 hardening and product options
present). Engineering candidate `eb782c5f` carried the defensive fresh-root
AppArmor profile-load fix (`in_root apparmor_parser --replace --skip-cache
/etc/apparmor.d` before package enforcement) now included in
`image/debian/builder.sh`, distinct from the resulting hosted commit, which
did not build this already-attested disk. After normal guest exits drained,
isolated unmodified host checks reverified the identical retained
`1,814,102,016`-byte `way-test.qcow2` image (SHA-256
`6c62573c8d4c5c8d9d67d91d5458eb8a58569a2c04be849d40c08a33b802da11`, builder
disk digest `227ebdbf62ba1c53...`, `0` image errors, `14.07%` allocated,
`0.00%` fragmented) under a `69.5%` observed peak within the strict `70%` work
guard. All ordinary stopped-image gates passed: `812` installed packages,
`31,778` package-owned files checked against `dpkg` (`3,005` package ELFs, `0`
unowned ELFs, `21` guest-built project programs, `14` kernel modules, `21`
held-program policy checks), `106` AppArmor profiles loaded through enforcement
and seal, strict brand checks (`0` enforced findings across brand, dress,
identity, services, and boot), GRUB single-kernel boot check (`7.3.4-way+`,
`a5ee6b8d70454f1b`, `1` kernel, `0` UKI, `4` GRUB loader lines), AI and staged
payload checks, and expanded old-UUID scan (`2` files, `9.9` s), with the
pristine basis verified unchanged. A native BIOS smoke test of the same image
loaded `7.3.4-way+` through GRUB, reached the WayLinux first-boot setup prompt,
and powered off cleanly. On December 8, the standard installer wrote this product to
a blank 12 GiB virtual disk. A full comparison found identical virtual contents,
the installed disk passed its image check with zero errors, and the source image
retained its SHA-256. Strict SPDX 2.3 generation and verification against the
pinned source index passed for the same source image. Its inventory contained
837 SPDX package records and 838 relationships, including the 812 installed Debian
packages.

Two offline BIOS boots of the same image verified first-account setup and return
to the desktop. On the first boot, the user completed setup and signed in through
GDM to a GNOME Wayland session. On the second boot, the saved setup was recognized
and the same ordinary account signed in through GDM again. The desktop showed
the WayLinux wallpaper on both boots. Both guests powered off cleanly. Each
kernel journal contained 579 records with zero missed. The complete stopped
system journals contained 1,889 and 1,802 records respectively. The source image
retained its SHA-256.

A separate offline two-boot BIOS/GRUB check on the same signed-media-derived
`6c62573c...` standard image verified the optional second local account flow and
persisted return boot. On the first boot, graphical setup created the owner
account and a disposable second local account (`ai` enabled, agents disabled); at
the branded two-user GDM greeter, selecting the second account triggered the
administrator-enforced first-login password change (`Current password`, `New
password`, `Retype new password`), entered an authenticated `1280x800` GNOME
Wayland session (loopback-only networking, zero providers, offline `ai` exit `3`),
logged out cleanly to GDM, signed back in with the replacement password to a
second distinct Wayland session without a password-change re-prompt, and powered
off cleanly (`2,587` stopped journal records, `583` kernel records, zero missed,
warning check passed, PAM expired-password and password-change counts of `1`
each, and two opened and closed GDM sessions). On the second boot, saved setup
was recognized with no first-boot re-prompt, the second account signed in at GDM
directly with the persisted replacement password without a password-change
re-prompt to an authenticated Wayland desktop, and powered off cleanly (`1,812`
stopped journal records, `581` kernel records, zero missed, warning check passed,
PAM expired-password and password-change counts of `0`, and one opened and closed
GDM session). Closed-disk readback confirmed clean ext4 unmounts, private `0700`
home directories, preserved group boundaries (`wayuser` in `adm` and
`way-prompt-desktop`; second account in `way-prompt-desktop` only, outside `adm`
and `sudo`), unchanged `/etc/way/image-manifest` and `/boot/vmlinuz-7.3.4-way+`,
zero persisted disposable credentials, and unchanged source image SHA-256
(`6c62573c...`).

The opt-in signed-installer pristine builder operator
(`tools/install-debian-builder.py`, with tracked pin, preseed template, and
helpers under `tools/signed-installer/`, offline builder and admission suites in
`tests/way-tools/signed_installer_builder_test.py` and
`tests/way-tools/signed_installer_admission_test.py`) and the opt-in Layer 1
builder preparation operator (`tools/prepare-debian-builder.py`,
`tools/signed-installer/layer.py`, and
`tests/way-tools/signed_installer_layer_test.py`) are now integrated while
keeping the default Debian cloud engineering builder (`tools/instance/`,
`image/`) unchanged per Decision 17. Under the shared heavy-lane lock and strict
`<70%` storage admission, a guarded native `install` run from the authenticated
`debian-13.7.0-amd64-netinst.iso` (`792,723,456` bytes, SHA-256 `a7ef94ac...`)
completed offline Boot 1 installation, Boot 2 normal GRUB boot with ordinary
user authentication, stopped-disk readback, plaintext secret hygiene scans, and
atomic no-clobber publication of a standalone `771,424,256`-byte (`12` GiB
virtual, mode `0400`, zero `qemu-img check` errors) `199`-package pristine
Debian `13.7.0` builder disk (SHA-256
`0d5bd540aca7e38d18170840ef9244f7dc8d8a5f7afce14ad3c428e5eba6e3c8`, manifest
SHA-256 `ac0846e04480a6fad353f86fda19ac97aa01700850974f1216e91554b63cd3c6`),
which passed independent authenticated `verify-disk`
(`authenticated-release-eligible`) alongside the earlier retained pristine disk
(`7bde9aea...`) with both source disks unchanged. Built atop that immutable
`0d5bd540...` Layer 0 disk without modifying it, `tools/prepare-debian-builder.py`
produced a reusable `8,585,216`-byte (`12` GiB virtual, mode `0400`,
`layer_tag=ce470a4ee75c`, `0` image errors) Layer 1 copy-on-write builder
overlay (SHA-256
`edf6984f0f98c66b78638cad358935e1eddbdd050e83ce3966f2f724b4b401c0`, `.record`
SHA-256 `96fdfa2b...`) that passed independent offline `verify-layer` (`PASS`).

On December 8, 2026, a full Secure Boot product image build ran on a throwaway
Layer 2 copy-on-write overlay backed by that verified Layer 1 builder overlay
(`edf6984f...` over unchanged Layer 0 `0d5bd540...`) from hosted revision
`50f625ce08f05d10da19d2d9b0d9f8c1b9ea8c49` (which already carries the
`TimeoutStartSec=130` restart-unit alignment and read-only checkout verifier
updates) and pinned kernel source `98a11927cfb44ade15df3bd2f822bad07925386f`
(`7.3.4-way+`, 66 patches, tree `12aec081...`), using fresh 7-day disposable
RSA-3072 test Secure Boot certificates (`pk.crt` `e92b6268...`, `kek.crt`
`d1f90e16...`, `project.crt`
`57b971dbbcab26135e8514ebc1bbfd90eccd16cefdffcca6e28d6aae2e2e18ee`, distinct
from any release or historical key) and a fresh guest-built, guest-signed
Secure Boot kernel (`bzImage` SHA-256
`2a44b76e394a759158810c27fab4a8a5cff060a319eb9b4add0f3b1d66302928`, `13` signed
modules, `kernel-guest-verify.sh --guest --boot` PASS). Under the shared
heavy-lane lock and `<70%` storage guard (`69.49%` measured peak), the builder
guest exited `0` (`440.2` s) and passed all canonical stopped-image checks
(`readback.py --strict`, `judge-boot.sh --handover shutdown`, `check-run.sh`
against all 3 pinned archive indexes, `build-console.py debian-secureboot`,
`812` installed packages, `106` AppArmor profiles, `21` guest-built programs,
`0` brand findings, `preview-kernels.py --kind uki`, `qemu-img check` `0`
errors), producing `way-test.qcow2` (`1,873,018,880` bytes, SHA-256
`b39ad643cc54f47ee04d26a190dc1bad9fe16f286c9e28aa6d5196a3700b4bff`), signed
`/boot/vmlinuz-7.3.4-way+` (`e912d26a...`), UKI `way.efi`/`way-previous.efi`
(`fc59ed5a...`), `BOOTX64.EFI` (`e554cb33...`), fresh enrolled OVMF variable
store `enrolled.fd` (`540,672` bytes, SHA-256
`a2fd0cad86956cf481f97cc38f8b0e38aa8eb8f4d1852dad90e405576e4e8320`, `code.fd`
`1a462955...`), and predicted `enter-initrd` TPM PCR 11
(`13b044c503adb419c3291c75b3806fff05524749265bfead322acf33abf5a5c9`), with both
Layer 1 (`edf6984f...`) and Layer 0 (`0d5bd540...`) reverified unchanged
afterward. Packaging (`tools/preview/package`, `form qcow2`) produced the
packaged `50f625ce` `qcow2` preview image (`733,806,592` bytes, SHA-256
`c71f93890621c01d29d512a2f621cd5c51f5be0eaa19f3c2f6863e1936ecabe4`) and
enrolled `-vars.fd` (`a2fd0cad...`, `MANIFEST` `2debe096...`);
`tools/bundle-sources.py --full --vars --companion edk2=2025.02-8+deb13u1`
built all `5` matching source assets (`812` installed packages, `550` source
pairs, `1,744` files); strict firmware-bound SPDX 2.3 SBOM generation and
verification (`tools/sbom.py --image --strict-policy --firmware-vars`,
`618,424` bytes, `837` packages, `838` relationships) passed on both
`way-test.qcow2` (`e7cf3771...`) and the packaged `50f625ce` `qcow2` preview
image (`71d42b3e...`, matching `--firmware-vars` + `--kernel-cert`). Signed with a fresh disposable engineering Ed25519 key
(`SHA256:EI5LjyPaw49CNa4vdbPTQFLhM5menpOwzkaIVrvDDHY`, private key destroyed
immediately after signing, distinct from any release key), stock
`tools/preview/verify` passed, `tools/preview/verify-sources --only` returned
`PARTIAL` (`exit 2`), full `tools/preview/verify-sources --image --disk` passed
(`5` source assets, `812` packages, `550` source pairs), a tampered-manifest
control was refused (`exit 1`), and `tools/check-sources.py --release` still
refused `LicenseRef-waylinux-brand-proposed` (`R5 release licence`). The
previously verified `4bd9631f` engineering packet (`da67f5e8...`) remains
intact and separate.

An isolated offline graphical acceptance run on a controlled Debian 13 KVM host
verified that packaged `50f625ce` Secure Boot build (`c71f9389...`) through the
literal `docs/preview-vm.md` recipe (`WAY_PREVIEW_REPO` on a read-only checkout
plus external `WAY_PREVIEW_WORKDIR`, zero symlinks): `verify: PASS`, tampered
asset refused, blank 12 GiB `installed.qcow2` created (`qemu-img check` `0`
errors, `qemu-img compare` identical), offline (`-nic none`), booting
`Boot0000` (`\EFI\Linux\way.efi`). Boot 1 (`7.3.4-way+`, Secure Boot active
`06 00 00 00 01`, `none [integrity] confidentiality`, loopback-only `lo`)
completed graphical first-boot setup (`ai=enabled`, `agents=enabled`, single
account), branded GDM Wayland login, offline Ask Bar and `ai` CLI exit `3`,
`Ctrl+Alt+F10` trusted attention screen phrase enrollment and recall, and live
verification of the `TimeoutStartSec=130` (`2min 10s`, `RuntimeMaxUSec=infinity`)
restart units (`way-image-restart.service`, `way-seats-restart@wayuser.service`)
across all three `ai restart way-w1-harmless` cases: late approval at `85` s
elapsed (`PENDING` with `53` s remaining at `69` s -> `exit 0`,
`outcome status=0`, 2x `repoll status=0`, `way-w1-harmless.service`
`InvocationID` rotated once from `d873f78a...` to `8283b233...`), ordinary
denial (`exit 1`, `outcome status=-11`, `InvocationID` unchanged), and true
`120`-second expiry (`exit 1`, `outcome status=-7` at `120` s elapsed with unit
`Failed with result 'exit-code'` before systemd's `130` s bound, `InvocationID`
unchanged), plus runtime TPM PCR 11 matching predicted `enter-initrd`
(`ec4ffc26...` -> `13b044c5...`), live `way-audit-check` `VERIFIED` (`141`
records, `0` gaps/dropped/breaks, `pcr_mismatch=false`), and clean poweroff
(`exit 0`, `qemu-img check` `0` errors). Boot 2 via the saved `boot.sh` skipped
setup (`Way setup already complete.`), signed in directly through branded GDM
to GNOME Wayland, matched Boot 1 TPM PCR 11 (`ec4ffc26...`), passed
cross-boot `way-audit-check` `VERIFIED` (`boots=2`, `recoveries=0`, `147` and
`35` records, `0` gaps/dropped/breaks, identical `ak_sha256` `b00026ed...` and
`boot_pcr_sha256` `986638da...`), and powered off cleanly (`exit 0`,
`qemu-img check` `0` errors, `medium.qcow2` `c71f9389...` unchanged).
Stopped-disk readback (`tools/readback.py --strict` and
`tools/journal-export.py`) verified `/etc/way/image-manifest` (`50f625ce...`,
`98a11927...`, `image=secureboot`, fresh disposable certs), preserved all three
F6 outcomes (`0`, `-11`, `-7`) in the stopped Boot 1 `way-image-restart.service`
journal, and passed unmodified `tools/judge-boot.sh --powered-off --scope
guest:image --scope base:debian` on both Boot 1 (`2,601` journal records, `663`
kernel records, `0` missed, `stopped=1`) and Boot 2 (`1,867` journal records,
`650` kernel records, `0` missed, `stopped=1`). Opt-in release build wiring
into default `image/build.sh`, provider setup, second-account
trusted-attention/consent walks, release key custody (Decision 7), brand
licence settlement (`R5 release licence`, Decision 13), holder-authorized
release signing, external guide-only reader acceptance from a public download,
and full release acceptance remain open.
[Instance and media verification](interfaces/way-instance.md)

On December 8, 2026, an independent engineering reader tested the Secure Boot
image built from source `50f625ce` on a Debian 13 KVM desktop. The reader used
the published guide and verifier at `31d83c72` from a read-only checkout with
a separate writable directory. Both engineering signatures verified. The
733,806,592-byte boot image had SHA-256
`c71f93890621c01d29d512a2f621cd5c51f5be0eaa19f3c2f6863e1936ecabe4`.
The source check verified five assets, 812 installed packages and 550 source
pairs. The firmware-bound SPDX inventory matched on regeneration.

The verified image installed onto a blank 12 GiB virtual disk and passed a
full comparison. With networking off, the reader completed graphical setup
at 640 × 480, signed in through GDM to GNOME Wayland, checked the offline AI
setup message and enrolled and recalled the private phrase. The same user
signed in again after a clean shutdown. Ordinary approval restarted the sample
service and denial preserved its invocation. An approval at 77 seconds
succeeded within the displayed 120-second window. With no decision, the
request expired after 121 seconds and the service kept its invocation. The
guest audit verified both boots with zero gaps, drops or breaks. Both
shutdowns completed cleanly.

On disposable copies, the reader booted the fallback unified kernel image, restored the
primary boot path using the manual and scripted recovery routes, and rescued
145 home files and the setup record before a fresh install. The restored
install matched the verified medium. The manual recovery guide now calls
`/usr/sbin/sgdisk` by its path on Debian 13 and frees the pristine temporary
disk before converting the repaired disk. The supporting Debian desktop's
separate strict journal check flagged five startup warnings. Its stopped
journal reported zero missed kernel records.

The agent-operated reader received a local packet with disposable engineering
signatures.
The private repository had no GitHub Release at the time of the check.
Holder-authorized downloads and an external reader's guide-only acceptance
remain open. [VM recipe](preview-vm.md) · [First-use guide](preview-guide.md)
· [Recovery guide](preview-recovery.md)

On the same date, an opt-in preflight disk-headroom guard was added in
`tools/preflight-reclaim.py` and wired into `image/disk_peak.py` (defaulting
to unchanged legacy behavior when `WL_PREFLIGHT_RECLAIM_PINS` is unset),
covered by 8 focused host test groups in
`tests/way-tools/preflight_reclaim_test.py` (wired into
`tests/way-tools/run.sh`). Before planned disk-heavy work starts, it enforces
a strict ceiling (projected bytes plus reserve strictly below the configured
limit, default `70%` and capped at `85%`) and reclaims only explicit
owner-selected, single git-ignored regular files backed by a closed receipt
verified against a pinned SHA-256, expected JSON fields, or both, using
full-readback `verified-duplicate` or `lossless-archive` under kernel-verified
`lane-heavy.lock` ownership and verified protected pins.
[Reproducible builds and preflight headroom](interfaces/way-reprobuild.md)

In offline release-tooling verification against this same immutable
`1,814,102,016`-byte standard BIOS/GRUB disk (`a1d404fe`, commit epoch
`1796604043`), `tools/sbom.py --image` (`generate` and `verify`, default and
`--strict-policy`) was strengthened to read the ext4 partitions once and check
the actual installed SHA-256 of every represented guest-built and staged project
program (including `/usr/lib/way-w1/way-agent-run`,
`/usr/lib/security/pam_way_rights.so`, same-named programs at distinct paths,
and agentic paths), refusing missing, symlink, oversized, unmapped, or
mismatched programs with a bounded diagnostic. The fix also corrected
`sourceInfo` installed-path reporting for guest-built
`/usr/local/bin/way-ai-setup` and staged `bin/way-agent-run`. Under
`--strict-policy` with pinned `tests/way-sources/pins/SOURCES-INDEX.tsv`, the
corrected tool deterministically generated and verified the 837-package,
838-relationship SPDX 2.3 inventory (`618,058` bytes, SHA-256
`f2493c8f73a85011b59294574f816fb09d38925880a80d6e64725c9acd38e887`), and the
disk-only run without `--source-index` passed at `435,200` bytes (SHA-256
`7314f36100230c7dfd93167fcd81e9b5bdf7ea152f3c184629558a5eb5f21cca`). Direct
stopped-disk reconciliation matched all 21 guest-built programs,
`/usr/lib/way-w1/way-agent-run`, all 812 installed package versions and
copyright files, 26 common licences, and 549 single-group BIOS Debian source
pairs across 1,741 local pool files. This check covers the unsigned engineering disk.
A signed preview packet and matching signed source bundle remain open for `a1d404fe`.

The source companion tools now support `form split` preview packages alongside
standalone `form qcow2` packages. `tools/check-sources.py` parses `WAYPREVIEW01`
strictly, checks every split part in exact order for size and SHA-256, streams
zstd decompression against the manifest image record, and binds the stopped
qcow2 disk to both manifests. `tools/preview/verify-sources --disk` also accepts
`form split` packages. Against the frozen `4bd9631f` engineering Secure Boot
split packet (`MANIFEST` SHA-256
`4a587ea022b03da81318ebf5e3beee2ee32e381c2ac43c6869c3db897622a1c3`),
`tools/preview/verify` checked the test signature and reassembled the
1,873,018,880-byte disk
(`da67f5e893c5823a776e1e024afa64c4bcec393721bfe07216659219e6d7487d`).
`tools/bundle-sources.py --full` produced the deterministic 12-index source
companion (`SOURCES-MANIFEST` SHA-256
`8ee138d586475000347b7cb1fde78a7782655699ab2cbc8d6c262ca4085c81ac`, five assets
within the 1.9 GiB asset limit). `tools/check-sources.py` then passed full
stopped-disk R1–R7 verification across 812 installed packages and 550 source
pairs (1,744 Debian source files including firmware source `edk2`), 916 notices,
source publication checks, and full 66-patch kernel replay to tree
`12aec08103ae8d628f8ae3d9ff1c1c0a191576ed`. An SPDX 2.3 SBOM generated from the
stopped disk metadata also verified under `--strict-policy` (SHA-256
`5a4b95b600207d5007f401ac62aea31d950ff1dfd5dc06d75e416a413f522202`). These
checks establish offline disk and source-bundle integrity for the `4bd9631f`
engineering packet. Signed consumer verification with `tools/preview/verify-sources`
still refuses an unsigned `SOURCES-MANIFEST`, `--release` still refuses the
proposed brand licence identifier, and holder-authorized release signing remains
separate. [Preview download signing](preview-signing.md)

`tools/sbom.py --image` (`generate` and `verify`, default and `--strict-policy`)
now verifies signed Secure Boot kernels on stopped disks without weakening
unsigned-image or installed-program checks. For images marked `image=secureboot`
in `etc/way/image-manifest`, the tool requires an explicit caller-supplied public
trust input (`--kernel-cert` for a public X.509 PEM certificate or
`--firmware-vars` for an enrolled OVMF variable store with `SecureBootEnable=1`,
`db` certificates, and `dbx` revocations), reuses `tools/release/signatures.py`
to check PE layout, PE checksum, zero certificate-table padding, and a single
trusted, unrevoked Authenticode signature, and strips the signature to bind the
underlying unsigned bytes to the manifest `kernel/bzImage` SHA-256. In
`SPDXRef-Project-Kernel`, `checksums` records the installed signed
`/boot/vmlinuz-<release>` SHA-256, and `sourceInfo` separately reports the bound
unsigned build digest, the PE Authenticode SHA-256, and the verified sole signer
certificate SHA-256. Against the stopped `4bd9631f` Secure Boot disk
(`1,873,018,880` bytes, SHA-256
`da67f5e893c5823a776e1e024afa64c4bcec393721bfe07216659219e6d7487d`),
`--strict-policy` with pinned `tests/way-sources/pins/SOURCES-INDEX.tsv`
produced byte-identical 837-package, 838-relationship SPDX 2.3 inventories from
`--kernel-cert` and `--firmware-vars` (`618,424` bytes, SHA-256
`5302e615993c34f71e5277a499834411e25cb2b8369571fe0f2e9b675dc69d2b`, disk-only
`435,566` bytes, SHA-256
`042a8cadc7eb10257e0ae24bcea734c2816b5845b3f12685e61c4d92c01f157b`), binding
signed `/boot/vmlinuz-7.3.4-way+`
(`ba3af06b95e41e66f5ddce5d9316b5dc2f9ec70d6c20f06235ef1e1522b1aa01`) to
`kernel/bzImage`
(`fedb323b71b607bfdade49116f93e60092007026407382273c4ca318a6e2e21c`) under signer
certificate `92bcae659cecbc9fb98209f031ee9e82d38292223541242381409630871c3419`.
Re-running the unsigned `a1d404fe` disk (`7aa4e0c2...`) reproduced
`f2493c8f73a85011b59294574f816fb09d38925880a80d6e64725c9acd38e887` unchanged.
EFI, UKI, and module signature audits remain in `tools/release/audit.py` and
`tools/preview-kernels.py`, and holder-authorized release signing remains open.
[Licensing and SBOM](LICENSING.md)

On December 8, 2026, an isolated offline engineering rehearsal on a prepared
Debian 13 KVM graphical host exercised the literal `docs/preview-vm.md` recipe
and `docs/preview-guide.md` walk against the maintained `4bd9631f` UEFI Secure
Boot split packet (assembled disk `1,873,018,880` bytes,
SHA-256 `da67f5e893c5823a776e1e024afa64c4bcec393721bfe07216659219e6d7487d`),
whose unchanged `MANIFEST` (`4a587ea0...`) and reproduced `SOURCES-MANIFEST`
(`8ee138d5...`) carried disposable engineering test signatures
(`SHA256:9+KNDNGNm+BskEfH3737OWM+XdhEKQekkboAKLJpUDY`; disposable private key
destroyed after signing, distinct from a public release key). Manual OpenSSH
verification, `tools/preview/verify`, tamper and wrong-signer negative controls,
full `tools/preview/verify-sources --image --disk` (`5` source assets, `812`
installed packages, `550` source pairs), and signed-kernel SPDX 2.3 SBOM parity
(`5302e615...`) all passed, while `tools/check-sources.py --release` still
refused the proposed brand licence identifier. Installed onto a fresh 12 GiB
virtual target (`qemu-img compare`: identical), Boot 1 (`7.3.4-way+`, Secure
Boot and integrity lockdown active, loopback-only networking) completed
graphical `640x480` first-boot setup (`ai=enabled`, `agents=enabled`, single
account), branded GDM Wayland login, offline Ask Bar and `ai` CLI exit `3`,
`Ctrl+Alt+F10` trusted attention screen phrase enrollment and recall, benign
`ai restart way-w1-harmless` expiry control, approval (single service restart),
and denial (service unchanged), live `way-audit-check` `VERIFIED` (`152`
records, `0` gaps/dropped/breaks), and clean shutdown (`qemu-img check` `0`
errors). Boot 2 via the saved `boot.sh` skipped setup, persisted Wayland login,
matched predicted TPM PCR 11
(`9cedbd402018e0064be04d68131dd9d003779f28a02b430d485e3a3b1992a3f6`), passed
cross-boot `way-audit-check` `VERIFIED` across `2` boots (`158` and `33`
records, `0` gaps/dropped/breaks, `0` recoveries), and powered down cleanly.
Fresh native stopped-journal readback and digest verification of the December 6
recovery trial on the identical `da67f5e8...` disk also confirmed all `54`
evidence entries and both stopped native journals (`1,147` fallback records on
`way-previous.efi` and `1,130` repaired records on `way.efi`, `0` missed kernel
records, `11,267,997,696`-byte root unchanged), with `tools/preview-recover.py`
boot-chain helpers unchanged while separate `save-home` now supports an absent
optional setup record.

Actionable reader findings from that rehearsal and review are now integrated in
source and documentation: `docs/preview-signing.md` clarifies that users check
out the guide and verifier revision identified in the release text independently
of the image's own source revision (frozen `4bd9631f`'s
`tools/preview/verify-sources` refused `--disk` for split packages until hosted
revision `99a29ed922a2701f0c84ac7cf7d200ed5bf678d8`; later tested checkouts
qualify); `docs/preview-vm.md`, `docs/preview-guide.md`,
`docs/preview-recovery.md`, `docs/preview-signing.md`,
`tools/preview/verify-sources`, and `tests/way-preview-docs/host_fixture.py` add
read-only checkout support (`WAY_PREVIEW_REPO` and `WAY_PREVIEW_WORKDIR`),
truthful `640x480` setup scroll and focus guidance, and a consolidated Debian 13
host prerequisite table (with the updated `docs/preview-signing.md` source block
verified on a physically read-only checkout against the `4bd9631f` engineering
pair using an external spaces/commas work directory: `5` source assets, `812`
installed packages, `550` source pairs, scratch cleaned); and
`image/guest/way-image-restart.service` and
`image/guest/way-seats-restart@.service` align `TimeoutStartSec` from `30` s to
`130` s (removing inert `RuntimeMaxSec=30` on `Type=oneshot`, covered by host
checks in `tests/way-image/action_route_test.py`) to match the 120-second
consent deadline without loosening expiry, denial, or confinement rules, while
`docs/preview-guide.md` and `docs/interfaces/way-image.md` document the stable
no-card attention dwell (`5` s + `1.5` s closing notice, `60` s phrase-editor
limit) and 120-second card window. The immutable `4bd9631f` packet remains
unchanged; live boot verification of the updated `130`-second restart unit
timeouts is now recorded above on the freshly rebuilt `50f625ce` Secure Boot
image (`c71f9389...`) built over the signed-installer Layer 1 builder overlay
(`edf6984f...`). Public download readiness remains open: the repository
is private with `0` GitHub Releases and `0` tags, `download-key/preview-signers`
is not yet published (Decision 7 custodian and backup keys pending), `--release`
brand-licence settlement remains open, and no outside user can obtain a release
download today. [Preview download signing](preview-signing.md) ·
[First-use guide](preview-guide.md) · [Signed VM recipe](preview-vm.md)

Alpha acceptance still calls for a fresh reviewer to install the downloadable
preview using only the published guide. [First-use guide](preview-guide.md) ·
[Signed VM recipe](preview-vm.md).

**The base distribution is Debian 13, the only one supported** (decision 10). The tree builds its images, its kernels
(in the Debian builder guest) and its host tool root from Debian 13 and runs its suites on the
Debian 13 test instance; the old base, Ubuntu 26.04 LTS user space, has left the build
(`tools/instance/base.sh` refuses any base but `debian`; `docs/interfaces/way-instance.md`,
"Bases"). The standard, Secure Boot and agentic images build on Debian alone (`sh image/build.sh`;
`docs/interfaces/way-image.md`, "The Debian base"), with the WayLinux brand packages built for
Debian in the builder guest (`brand/README.md`). The preview was first assembled on the old base,
and its results there are the baseline (decision 15, below). The test instance's packages come from Debian's archive and security archive at one dated
snapshot, each under its own key, and each signed index is pinned in the tree by its digest
(`tools/instance/debian/archive-pins`): a run whose indexes are not the pinned ones fails in the
guest and again on the host, and after a failure nothing stays installable. The desktop,
the consent card and the two trusted screens run on the Debian desktop in the test instance
(`docs/interfaces/way-desktop.md`, `docs/interfaces/way-prompt.md`): Debian 13's system manager
lacks the session class the trusted screens use on the old base, so there the screens' account
runs in the ordinary class with its service manager masked, checked at provisioning, before
every trusted screen and live. Per the units' reports (not tracked), this is shown on instance
guests on both bases, while both were in the tree, and, from the image's own provisioning through its first boot, on the
Debian image (its walk approves a real card; a control build without the mask fails at
provisioning). The instance suites and their payloads declare the Debian base and take its disk,
kernel and account; on the Debian instance the fifth red-team battery (desktop and
automation) and the audit-quote runs give the verdicts of the record case for case (per the
unit's report, not tracked). The old-base preview is the baseline the
build based on Debian will be compared against (decision 15); what held on it, case by case, is in
[`review/baseline-earlier-base.md`](review/baseline-earlier-base.md): every suite and mode has a
run on it; the six that failed there were all fixed and pass (the two image comparisons last:
each image built twice is byte-identical), and the legs behind three of them have run. `waylinux`, and "WayLinux" in the brand, are the working name; the public
name is not chosen (decision 13).

**What the move to Debian still needs is its final verification**, and it is pending: one
integration run of every suite, walk and red-team battery on a recorded commit, and a
demonstration of the default build, tests and boots of every supported variant in a clean Debian
13 virtual machine (`tools/debvm/README.md`). Until both have passed, the move is not signed off,
and a result below that was shown on the old base is not claimed for Debian. Downloadable images
wait for that verified build (decision 14); the hosted checks run in a digest-pinned Debian 13
container and are dormant until the clean Debian 13 demonstration, when decision 23 activates them.

| Goal | State 2026-11-29 |
|---|---|
| 1 The kernel governs agents and models, and holds under attack | Built and merged; five red-team batteries in routine use, run by hand (nothing boots a guest on push); the stricter test runner is merged (an unexplained kernel warning fails a run, every judged ending flushes the kernel's rate limiter, the image walks check that audit serials are whole); in the wave's final integration run no failure was the product's. The five red-team batteries follow one rule since 2026-11-20 (`tools/redteam-verdict.py`, each battery's `cases.toml`): a case ends with a verdict, or not applicable with a listed reason, or not covered (counted apart), or not run, which fails the battery. Per the unit's runs on the old base (not tracked) every battery passes under the rule, with two open cases, both stated limits in `LIMITATIONS.md`; on the Debian base the batteries run again in the move's pending final integration run |
| 2 A hardened kernel whose contents can be verified | Hardening configuration and artifact checks merged; Secure Boot walks passed in secure, UEFI and BIOS modes on the hardened kernel in guests, with whole audit serials and clean kernel logs, in the wave 13 integration run on the old base (not tracked); the module order and two small audit patches that keep the context of Linux audit records are merged, with a suite that asserts them. On Debian 13 the Secure Boot image builds, with its boot chain made in the builder guest by Debian's tools (`docs/interfaces/way-secureboot.md`); its walks are part of the pending final integration run |
| 3 An installable system that people can use | The preview stack, first shown on the old base (decision 15), is on `main`: this project's kernels only, with a recovery tool (`tools/preview-kernels.py`, `tools/preview-recover.py`, `docs/preview-recovery.md`); a root built from a pinned package list (`image/packages/`); the brand (`brand/`, every choice there marked proposed) and its build-time check (`image/brand-check.py`). Per the unit's report, the image, Secure Boot and agentic walks passed with the AI setup fix; the old-base image walk's verdict kept in the tree is from before that fix and records its failure on that step alone; the walk's pictures in the tree are of a passing walk of the standard image on Debian 13 (`tests/way-image/evidence/README.md`). The standard, Secure Boot, agentic and release test images now build on Debian 13 alone, with the brand; the standard image passes its walk there (`docs/interfaces/way-image.md`, "The walk on the Debian image"), and the walks of every image are part of the pending final integration run. No way onto a real machine yet; first-boot setup works on the screen with the virtio keyboard, with the serial console as a fallback, on the standard image (`tests/way-image/evidence/README.md`, "The first-boot setup screen"); a reader also completed graphical setup and GDM sign-in on the test-signed Debian Secure Boot preview (`docs/preview-guide.md`) |
| 4 AI that ships | Decided: with no provider or key the system is explicitly in an "AI not configured" mode, with a bring-your-own-key setup; this is a mode and cuts no AI work. On `main`: that mode, and the AI setup service with which the owner configures a provider from the desktop session (`docs/interfaces/way-ai-modes.md`). Product builds contain no mock provider. No real provider is contacted in the tests; the owner's acceptance with a real provider is still to come, and the model set is open |
| 5 Release engineering | Byte-identical builds were shown in the wave 13 run; on 2026-11-20 each image kind, built twice on the old base, differed in one time-stamp file that a scheduler wrote in one of the two builder guests (`review/baseline-earlier-base.md`): fixed in the builder, where no timer or scheduled job runs any more (`docs/interfaces/way-image.md`, "No scheduled job in a builder guest"), after which the standard image built twice was byte-identical on each base, and so was the Secure Boot image built twice on the old base; signing, rotation and revocation tooling tested with test keys; an earlier release test image on the old base packed to 1.29 GiB, which fits one release asset (`docs/preview-signing.md`), and the size is not yet measured on Debian 13; the tools to package, sign and verify a download (`tools/preview/`) and kernel builds that do not depend on where the folders are (`tools/build-kernel.sh`) are on `main`; so are the tools for the source that will accompany a downloadable image (`tools/check-sources.py`, `tools/make-notices.py`, `tools/fetch-debian-sources.py`, `tools/bundle-sources.py`, `tests/way-sources/`): the source packages of the Debian test image's installed packages are fetched from the pinned snapshot, each file checked against the signed indexes, and bundled the same way twice; such a bundle verifies in the source-only mode, and the full check (the binary indexes, the notices in the image, the project and kernel sources) is implemented on `main` (`tools/check-sources.py`); full-disk verification against a current image and its companion awaits one image build (`tests/way-sources/W22-proof.md`) (W22, in progress); every build recipe of the project's own programs now takes one set of hardening flags (`services/compat/buildflags.sh`), the static C programs are position-independent, and a policy says how each of the image's 24 own programs must be linked (`image/programs.policy`), with a check that refuses any file shape the named compilers do not emit (`tools/linkpolicy.py`, `tools/linkpolicy.shape`, `tests/way-linkpolicy/`); that check catches mistakes of the recipes and is not a proof against a file made to deceive it (`docs/interfaces/way-linkpolicy.md`); the programs are compiled in the image's builder guest with Debian's compilers (`image/guest-build.sh`; no row carries a temporary expectation for a build on the machine any more), and on Debian's compiler (GCC 14, which writes no fortification level into its compile record) the level is judged from each GCC C unit's macro table (`.debug_macro`, written under the recipes' `-g3`): the command line's last word on `_FORTIFY_SOURCE` must be level 3 and `__OPTIMIZE__` above 0, with no later definition or removal of either in the unit, and a GCC 14 unit without a macro table fails `fortify` (`tools/linkpolicy.py`; it is no longer reported as not judged); a guard lists where tracked build and test files fetch from and fails when that list grows (`tools/check-base-sources.py`, its row files beside it): today it holds no row that fetches from the earlier base's vendor or through a machine's own package configuration, so its strict mode passes (the hosted CI workflow, `.github/workflows/host.yml`, now runs every job in a digest-pinned Debian 13 container with the snapshot as its only package source and the tool root's compilers, and is dormant until decision 23, which records the container's digest at activation); it guards against an ordinary edit, not against a fetch that someone sets out to hide (`docs/interfaces/way-instance.md`); a relay through which a builder or test guest that is given the network reaches only the hosts derived from the pin files, with a record of every run that a judge reads, is on main with its host tests (`docs/interfaces/way-egress.md`); the runner does not call it yet; no release keys, versioning or hosting yet |
| 6 Updates after installation | Not started |
| 7 It runs on real hardware | Not started; needs machines |
| 8 Ready to be public | A publish-safety audit was done, per its unit's report. Decided: a sanitized history with a private map to the original, the licence split drawn by component, the reviews and known limitations published, source first (decision 14). On `main`: the licence texts and notices (`LICENSES/`, `COPYING`, `NOTICE`); the component table and the provenance inventory, with the owner's two answers of 2026-11-19 recorded (`docs/LICENSING.md`, `docs/PROVENANCE.md`); the licence-line check and its two further rules (every identifier used has its text; no GPL-2.0-only file takes in an Apache-2.0 or a GPL-3.0 file) in `tests/way-tools/spdx_check.py`; the publish check (`tools/publish-check.sh`); the history export tools (`tools/sanitize-export.py`, `sanitize-dryrun.py`, `sanitize-verify.py`); the publish check and these three tools pass their own output through one filter that masks credential-shaped text (`tools/redact-streams.py`, which states its purpose and what lies outside it); a publication freeze in the publish check (`tools/publish-freeze.txt`): from a recorded commit on, every commit message is judged like a file, and the old-base pictures are listed by digest in a list that may only shrink; the security policy, the known limitations and the security model for readers outside the project (`SECURITY.md`, `docs/LIMITATIONS.md`, `docs/SECURITY-MODEL.md`, `docs/review/`); the download-signing tools; the contribution terms (`CONTRIBUTING.md`) and the Apache-2.0 interface headers of the services (decision 12). Done 2026-11-29: the screenshots taken on the old base have left the tip and the exported history (decision 14), and the sanitized history (`docs/HISTORY.md`) is pushed to the project's private repository, which is treated as public; its published tip is `8c0b23fd54d9db39c8f4481b5d1f58039330f8c6`. GitHub Actions is switched off there and the hosted checks are dormant, so no workflow has run. Still open: the name search and the public-facing identifiers that change from the codename (decision 13), and the owner facts below |
| 9 Independent assurance, and keeping up with upstream | Independent review of every change before it merges and the batteries are routine; the small document commits that land between reviews are read afterwards in a closing read (the last on 2026-11-21); a workflow for host checks on every push and pull request is on `main` (`.github/workflows/host.yml`; it boots no guest); the source is pushed, but the workflow is dormant and GitHub Actions is switched off on the repository, so it has not run there; its jobs run in a digest-pinned Debian 13 container (no job runs directly on the hosted runner any more), and it is dormant until the clean Debian 13 demonstration, when decision 23 activates it and the container's digest is recorded (`tools/check-workflows.py` refuses an active workflow without it); no review of a whole release candidate and no rebase onto a newer kernel base yet (decision 21: fixes stay in the tree and the project does not approach outside parties) |

## Work packages

The rows below record each package's gate as it was first shown. Where a row names Ubuntu 26.04
user space, the earlier base, it records results on that base, which has since left the tree;
they are shown again on Debian 13 in the move's pending final integration run.

| Id | State | Evidence or next step |
|---|---|---|
| W0 Base | **Done** 2026-11-13 | Linux 7.3.4 with our configuration builds in about five minutes and boots in a guest in under a second; three Rust sample modules load; `sh tools/run-vm.sh` reports PASS |
| W1 Governance core | **Gate passed** 2026-11-14 | On our kernel, in the Ubuntu instance (`sh tests/way-w1/run.sh`): the ported consent plane and action gate run on the real kernel devices; an agent with its own principal, Landlock rules and systemd limits asks to restart a service, the card is approved, the token is redeemed once and systemd restarts it; acting without approval, replaying a token or using another requester's approval is refused by the kernel; memory, task and CPU limits hold; module, BPF, cross-principal signal and trace are refused even with root capabilities; every transition and refusal is on the audit chain, verified against the TPM. Gaps: the presenter is a terminal program, the executor is trusted, audit is not yet collected persistently |
| W2 Memory | CPU side merged 2026-11-14; GPU and NPU wait for hardware | Model store (`CONFIG_WAY_STORE`): a model file is accepted only with a valid fs-verity signature from the store's sealed keyring, held once and shared read-only by descriptor (four mappings of a 4 MiB model cost 4 MiB in total); the engine loads from it without copying, bit-exact on 2,000 golden cases. Purgeable buffers for KV caches: charged to the owner's memory cgroup, freed coldest first under pressure, never while pinned, purges audited (`sh tests/way-store/run.sh`). With the store present the engine refuses unsigned models from a user buffer; only test kernels (`CONFIG_WAY_ENGINE_TEST`) have a switch to allow them. Next: GPU and NPU import of the same buffer, on a second machine |
| W3 Small model in the kernel | **Gate: stays experimental** 2026-11-14 | Engine merged 2026-11-14 (`/dev/way-engine`, Rust, integer only): the old scorers reproduced, 21 models and 2,108 golden cases bit-exact in the guest. Measured, and re-measured on the merged code: with its reschedule points, models up to 16 million parameters run flat out on every CPU with no harm to other tasks' wake-up times (median 7 to 8 us against 6.6 us for a user-space loop); without them, harm from about 100,000 parameters. Decision core merged 2026-11-14 (`/dev/way-decide` and `way_decide()`): typed questions, answers only from the rule-approved set, rule fallback on every failure, every decision audited; the old scorers are its first four schemas, all in shadow (12 host tests, 17 guest cases). First live call site 2026-11-14 (`CONFIG_WAY_HOOK`, `drivers/way/hook/`, `sh tests/way-hook/run.sh test` and `measure`): the kernel's out-of-memory victim choice is recorded and, from a work item after the kernel has acted, asked of the decision core with forced shadow authority; the kernel always does the rule's choice (seven shadow actions, six exact audit records, three bound decisions agreeing with the host reference; engine absent, no model, unbind mid-run and audit full all leave the kill unchanged). At most one snapshot per 250 ms. Measured against the hook off (`run.sh measure` and `trace`, up to 50 passes, load recorded): the millisecond tails are in the whole memory-fill, victim-exit and wait operation and appear with the hook off as well (worst under load: 36 ms off, 37 ms loaded without a model, 32 ms bound); the hook's own worker never took more than 61 us; `out_of_memory()` costs a few microseconds more with the hook on (median 44 us against 36 us). The two early spikes of 95 and 53 ms did not recur and stay unexplained. With the option off, `oom_evaluate_task()` and `out_of_memory()` compile to the same machine code as upstream (`tests/way-hook/compare-off.py`). Verdict by the W3 gate: the hook stays experimental, off by default, and is not in the image |
| W4 Loadable policy | First result 2026-11-14: **no benefit; nothing ships** | `scx_way` (a `sched_ext` scheduler built from the kernel tree's own tools, carrying the old project's scheduler scorer) works and is contained: switching, error and stall ejection back to the default scheduler pass in the guest (`sh tests/way-sched/run.sh test`). Measured against Linux's default scheduler it loses badly on wake-up latency (median 1.3 to 1.6 ms against 0.06 ms) for at most 1% more throughput. Verdict: the default scheduler stays; `scx_way` is not loaded on a real system and the scorer remains an experiment. The same gate applies to every later scorer |
| W5 Instance and desktop | In progress | Instance works 2026-11-14: Ubuntu 26.04 user space boots on this kernel in about 4 s with no failed unit and runs a judged payload (`sh tools/instance/run-instance.sh tools/instance/payloads/gate`); a GNOME desktop disk boots to a session. The broker and the `ai` command are ported (`services/broker`, `services/ask`): answers labelled on every line, terminal controls neutralised, caller identity from the kernel, typed errors within deadlines (53 host checks, also under sanitizers); `ai` answers from a mock provider inside the instance. The Ask Bar runs on GNOME in the instance on our kernel (`sh tests/way-desktop/run.sh`, driven by scripted keys, judged from screenshots): labelled answers. The first graphical consent card, a dialog inside GNOME, has left the tree and a built image that carries it is refused; a confined agent cannot reach the session bus, the accessibility bus, the Wayland socket or `/dev/uinput` (`tests/way-prompt`, `tests/way-redteam5`). The card runs in its own privileged session (`desktop/prompt`, `sh tests/way-prompt/run.sh`): a dedicated account's kiosk compositor on its own virtual terminal; the user's session is frozen while the card is open and restored after; neither an unconfined process of the user nor a confined agent can draw on it, read it, send it input, switch terminals or answer it; if the prompt session cannot start, the card is denied and the failure audited. Secure attention 2026-11-14 (`CONFIG_WAY_SAK`, `sh tests/way-sak/run.sh`): Ctrl+Alt+F10 is reserved in the virtio keyboard's receive path before input reaches the input core, so no process in the user's session, confined or not, can see, synthesise or suppress it (uinput and compositor input never reach that path); it always brings the real card or a trusted "no card is pending" or error screen, which shows a private phrase the holder set only in the trusted prompt session and which a look-alike cannot read. Judged from outside by real keys through QEMU and by glyph matching of the phrase (real 0.99, altered at most 0.73). The image refuses a kernel without built-in SAK or with test-only uinput. Since wave 6 the trusted path uses no threaded tools; the attention service is limited to 16 tasks and 16 MiB against a measured peak of 7 tasks and 3.6 MB; if a limit is hit the card is denied and a root stop hook outside the limited groups restores the desktop; the card kiosk has a 180 s limit for a ticket of at most 120 s. Gaps: the guarantee covers the virtio keyboard only; someone who has seen the phrase, or who controls the prompt account, can defeat the indicator; one seat with two local users, greeter switching and per-user agent/card/attention routing pass (`sh tests/way-seats/run.sh`); added accounts must change their initial passwords at first GDM login, and no card is shown until its holder sets a private phrase on the trusted attention screen; password-gated phrase rotation passes (`sh tests/way-phrase/run.sh`); shipped system triggers needing consent fail closed until an active account explicitly requests the action; two account-owned trigger loops, separate durable rates through restart and reboot, and a card bound to the matching account pass in `sh tests/way-agentic/run.sh`; concurrent seats and a real provider remain |
| W6 Image | **Test image passes its walk** 2026-11-14 | `image/build.sh` builds a 3.3 GiB disk image (Ubuntu 26.04 user space, our kernel beside the distribution's, the Way devices, services, broker, `ai`, Ask Bar, the consent card in its own session, the audit collector). `sh tests/way-image/run.sh` installs it onto a blank virtual disk and walks it from outside in about 72 s: first boot asks the two consent questions, password login on the console and on the desktop, a shell, an `ai` answer, the Ask Bar, one approved restart through the card, the TPM-anchored audit chain, power off from the desktop; a second install with AI and agents switched off refuses both. All 17 rows of the old project's acceptance walk, restated for this system, pass. The image also boots by UEFI with Secure Boot on (`sh tests/way-secureboot/run.sh`): our kernel is a unified image signed with a project key, every module is signed, the kernel runs in integrity lockdown; an altered kernel, initramfs or command line, a wrong key and an unsigned image are each refused at boot (`tests/way-secureboot/refusals.sh`); test keys are generated per run and never committed. No build-machine paths 2026-11-14 (`sh tests/way-reprobuild/run.sh`): C and Rust paths are remapped in the kernel, modules, services and image, and a bounded check scans kernel, modules, every staged binary and every disk sector for the project path, home folder, user name and host name (including the embedded kernel config, ext4 installed initrds, compressed modules and journal fields). Guest ext4 entries are read by inode so names and symlinks cannot become host paths. The EFI FAT32 partition, UKI PE sections and initrd, and the compressed kernel payloads inside the UKI and installed `vmlinuz` files are expanded and scanned from the images themselves. The final standard and Secure Boot wave 6 images pass across 6,915 and 6,920 expanded files respectively, each with a 125.3 s minimum filesystem reader deadline margin. The standard image must contain an installed `vmlinuz`, and Secure Boot must contain a UKI `.linux`; each extracted kernel is scanned raw and decompressed. Kernel compression supports gzip and zstd; other formats fail closed, and zstd frame parsing has a block cap. Crafted FAT traversal, dot-entry, cycle, cross-link and checksum faults, malformed PE sections, an ext4 directory loop and a UKI initrd bomb at the normal limit are covered by self-tests. Ext4 traversal has entry, metadata and reader-time limits; unsafe directory flags and needs-recovery filesystems are refused. Two clean kernel outputs match byte for byte for `bzImage`, `vmlinux` and all 17 unsigned modules; two image stages match across 107 files and their initrds match. Three consecutive standard qcow2 builds from the same source commits are byte-identical after the round-3 fidelity gate (SHA-256 `b8619e11fca9e656f6a05ec7e96289217bac4667b42ce9a5cd013e38893de14b`), as are two Secure Boot builds using one fixed test key and signed modules (SHA-256 `625d60075a5788f08fccc71f8f318749cde6df5acf52ac5be1935c132e4e270f`). Every standard, Secure Boot and agentic build compares its rebuilt ext4 filesystems offline with the builder source, including paths, types, ownership, modes, contents, xattrs, ACLs, hardlinks, link targets, device numbers and reserved blocks; package-owned log directories, underlying mount points and persistent journal behavior are retained. Checked sequential allocation and a non-sparse raw conversion avoid intermittent NTFS3 `EINVAL`; an observed shared-volume disk peak is logged per build. A committed host self-test changes each ext4 comparison attribute, and the gate now also checks exact clamped mtimes, inode flags, project IDs and filesystem metadata, plus persistent journal and clone-secret absence. An uncompressed BIOS GRUB core and allowlisted UUID rewrite keep the boot references aligned with the rebuilt filesystems; each rewritten disk offset is mapped to a declared file, root and boot ext4 and EFI FAT are checked again, and old UUIDs are scanned inside compressed image contents after conversion and Secure Boot signing. The in-build disk monitor stops exact PIDs in its private session at 85% shared-volume use and removes build scratch; four full standard builds passed the bounded expanded UUID scan on their first attempts, and the latest two from one source commit are byte-identical. The normal artifact passes the image, two-user and phrase-change outside walks; the signed artifact passes the Secure Boot outside walk and path scan; the agentic artifact passes its installed-image and action walks. The ordinary release test-image path builds and passes its outside walk, including refusal of a revoked UKI and boot of the new signer. Limits as they stood on 2026-11-14 (the last sentence of this row says what has changed since): test image only (it then carried the distribution's name and logos), mock provider, one seat (two local users since wave 7), a shim that kept the distribution's vendor trust; release hierarchy and dbx revocation are designed and QEMU-tested (`docs/interfaces/way-release.md`, `sh tests/way-release/all.sh`): separate boot, kernel, module, model and approval signers; every signing step is gated by an approved manifest and recorded, and the release audit (`tools/release/audit.py`) judges every signature the image ships, without a private key: each PE file on the EFI partition and the kernel inside each UKI, each `vmlinuz-*` in `/boot`, each module under `/usr/lib/modules` and inside every initrd must be signed exactly once by the release subkey of its role through the gate, or carry vendor signatures only, and every disk sector is searched for staging certificates; SBAT component generation advances in the rotated UKI; an old UKI is refused after dbx revocation and the new-signer UKI boots; event-log replay binds the signed UKI to release-produced enrolment, which quotes a clean boot and keeps a permissive replay weak. The approved enrolment is also shipped into a private test image and read back. Production key custody, authenticated firmware updates, vendor-trust removal and recovery remain. Since 2026-11-19 the old-base preview on `main` changes what this row says of the image: it carries only this project's kernels and the proposed WayLinux brand instead of the distribution's name and logos, it is built as the product with no mock provider, and the Secure Boot image's firmware boots this project's signed kernel images with no shim (`docs/interfaces/way-image.md`, "Kernel files, what can boot them, what checks them") |

Done 2026-11-14: the audit chain is kept across boots (`services/auditlog`, `sh tests/way-auditlog/run.sh`). A collector that holds, of the Way rights, only AUDIT_READ, together with the Linux capability `CAP_AUDIT_READ`, appends the records still in the ring to a journal that agents and users cannot write; records survive ring wrapping and a power cycle, and the next boot links to the previous one. Ordinary journal edits, re-hashing and truncation are detected; a flood is reported as exact counts of dropped and overwritten records. Signed quotes (`sh tests/way-auditquote/run.sh`, `secureboot.sh`, `race.sh`): the collector keeps a restricted signing key in the TPM and stores a nonce-bound quote with each checkpoint; the verifier checks signature, nonce, PCR digest and resetCount. Under Secure Boot, `anchored=quoted` requires a boot-chain digest in an independently produced `--boot-enrolment` file; `--require-enrolled` exits 1 unless every boot has that verdict. Multiple digests allow approved kernel updates. The boot link verifier now reports a helper-identity `WALINK01` mismatch separately from another writer's startup race; both weaken the boot. Torn journal repair is checked against random and short non-prefix suffixes. Quote failures leave an unquoted checkpoint and a weaker verdict, and each frame is checked before it is written. `sh tests/way-auditquote/replay.sh` remains an expected audit-only GAP: with only the key pinned, a permissive boot can rewrite history and obtain fresh quotes that verify. The Secure Boot replay in `secureboot.sh` checks an independently measured Way boot digest against the forged boot, weakens it and makes strict verification fail; use that enrolment policy for releases. A quote without Secure Boot proves signed PCR state, not a Way-enforcing boot. On the in-guest emulator a normal reboot does not advance resetCount, so only boots after a power-loss reset are quoted; records written after the last collection before a power loss are lost uncounted.

Done 2026-11-14: the rest of the old project's agent side (`services/agentic`, `sh tests/way-agentic/run.sh`): `ai restart <service>` and the same words in the Ask Bar raise the consent card through an exact-grammar route, questions and hostile input execute nothing; triggers and runbooks react to a failing unit and to a burst of refusals on the audit chain, with authenticated events and rate limits, and SYSTEM or DESTRUCT actions need the card even for root (both gaps of the old project closed). Of the 15 old verbs, 10 have Linux handlers and 5 are refused explicitly with reasons (`fs.write`, `fs.mkdir`, `proc.kill`, `audit.read`, `llm.chat`). Not carried: the old model-driven planner. Since 2026-11-14 rate limits and cool-downs survive daemon restarts and reboots (damaged or missing state fails closed, code -74), sustained memory pressure triggers exactly once per window, and trigger files reload on SIGHUP without loosening the shipped minimums.

## Repository state

The entries below are a record. The waves up to wave 13 ran on the old base; the entries after
wave 13 say which base each result is on.

- **Wave 5 merged.** Kernel `main` was at `74626cdfd` until wave 9, with 19 patches in
  `kernel/series/` against `base-v7.3.4`. Both repositories keep only `main`; temporary unit
  branches and worktrees are removed after merge. The wave 5 result is in
  `local/tmp/way-wave5/RESULT.md` (not tracked).
- **Wave 6 shown on `main`** (outer repository only; kernel unchanged): every suite, the image,
  Secure Boot and agentic images, all walks and both full path scans pass from clean builds
  (`local/tmp/way-wave6/RESULT.md`, not tracked). Remaining non-blocking items are listed in
  `local/tmp/review/FOLLOWUPS.md` (not tracked).
- **Wave 7 shown on `main`** (outer repository only; kernel unchanged): two local users on one
  seat, boot-chain enrolment for quoted audit verdicts (no automatic enrolment; an administrator
  provisions `/etc/way/boot.enrolment`), the publishing scan over the EFI partition, the signed
  kernel bundle and the kernels inside both images, and the prompt's remaining edges. Every suite,
  the four images (standard, Secure Boot, agentic, two-user) and both full path scans pass from
  fresh kernel builds (`local/tmp/way-wave7/RESULT.md`, not tracked).
- **Wave 8 shown on `main`** (outer repository only; kernel unchanged): release keys with
  manifest-gated signing and revocation, per-account automation, each person sets their own phrase
  through the trusted path, a live audit check that waits for a lagging collector and never reports
  lag as tampering, the consent card no longer floods the audit chain (batched collector), byte-
  identical images with an ext4 fidelity comparison and a disk guard, the Ask Bar hotkey fix, and
  walks that judge real states. Every suite and all images passed from fresh builds
  (`local/tmp/way-wave8/RESULT.md`, not tracked).
- **Wave 9 (red-team fixes) on `main`.** Kernel `main` was at `adcff2541` until wave 10, the
  reviewed fix branch merged by fast-forward. RT-1: a mint flood is charged to the minter and counted as drops. RT-3:
  perf events are refused for agents regardless of capabilities. A ticket can be read, shown and
  answered only from its requester's session, enforced in the kernel, and a foreign ticket gets the
  same `ENOENT` as a missing one. `/dev/way` tells a caller only its own principal. Agents emit
  USER audit records with their Way right alone; they hold no Linux audit capability.
  `kernel/series/` had 22 patches against `base-v7.3.4`; applied to the published tarball they gave
  the tree of `main`. On a fresh build of `main`, `tests/way-lsm/run.sh normal`,
  `tests/way-audit/run.sh notpm`, `tests/way-consent/run.sh normal` and both red-team batteries
  (`tests/way-redteam/run-rt.sh normal`: no open finding, no failure) passed. Open items are under
  "Wave 9 leftovers" in `local/tmp/review/FOLLOWUPS.md` (not tracked).
- **Wave 10 on `main`.** Kernel `main` was at `b9c500eb0` until wave 11: the two reviewed branches merged
  linearly, the second rebased onto the first with identical patches. The agents of one user share
  one audit pool (100 records at once, then 10 a second), so minting agents no longer buys fresh
  bursts; an event the pool refuses is counted under the agent's own name. A foreign ticket gets
  the same `ENOENT` as a missing one on every call that names a ticket, poll, withdraw and redeem
  included. The audit collector drops `CAP_AUDIT_WRITE` after its boot-link record. Whatever their
  capabilities, agents are refused module unloading (`REFUSE_MODULE_UNLOAD`), loading a kernel for
  kexec by either call, and the kernel-wide observation routes: what kernel lockdown guards
  (`/dev/mem`, `/proc/kcore`, kprobe registration), tracefs, debugfs and the bpf filesystem, the
  kernel log and Linux audit netlink (`REFUSE_KERNEL`), and fanotify permission events and marks on
  mounts, filesystems and mount namespaces (`REFUSE_WATCH`). In the outer repository: the release
  audit judges every signed file an image ships; every suite defaults to one kernel output per
  variant, built from `main` when its content stamp is stale (`kernel/variants.conf`,
  `tools/kernel-variant.sh`); the live audit check exits 3 when it is inconclusive because the
  collector lags; the audit verifier names every record kind. `kernel/series/` has 28 patches
  against `base-v7.3.4`; applied to the published tarball they give the tree of `main`. Shown in the integration run on
  `main` with every variant built through the helper and one suite at a time
  (`local/tmp/way-merge10/RESULT.md`, not tracked): way-lsm, way-audit and way-consent in all
  modes, decide, engine, hook, store, sched, W1, secure attention, audit log, agentic, audit quote
  (the permissive replay still reports its expected GAP), audit load, both red-team batteries and
  the hostile-model sweep with no open finding, the standard, Secure Boot and agentic images with
  their walks and refusals, the one-command release sequence and both path scans. One fixture
  needed adapting to the shared audit pool (the audit load walk's second bulk sample). Open items
  are under the wave 10 entries of `local/tmp/review/FOLLOWUPS.md` (not tracked).
- **Wave 11 on `main`.** Kernel `main` was at `94344112b` until wave 12: the two reviewed fix branches of the
  second red-team pass merged linearly, the second rebased onto the first with an identical patch.
  RT2-1: an agent is refused tracefs, debugfs and the bpf filesystem however the file is reached, an
  overlay a non-agent mounted included, because the task's real credentials are judged as well as
  the opener's. RT2-2: the shown-card slot is shared between users by turns; a card that has been up
  15 s gives way to the first card waiting in line, is Issued again with its deadline unchanged, and
  the displacement has a record of its own (`CONSENT_DISPLACED`, 0x0047, named by the audit
  verifier). RT2-3: the GAP statements for agents' dropped records are charged to their user's pool;
  what the pool cannot pay is stated as one GAP naming the pool. In the outer repository (way-tidy):
  kernel-variant outputs are locked in one order, with one Secure Boot scratch per run and
  environment inputs in the stamp; the live audit check gives exit 3 (lag) only when lag is all
  there is: a recorded failed anchor, or anchor breaks and drops the kernel counts but the lagging
  journal has not reached, are weak (exit 2), and counts below the journal's are refused (exit 1);
  private release test keys never outlive a step that fails or is interrupted. `kernel/series/` has
  30 patches against `base-v7.3.4`; applied to the published tarball they give the tree of `main`.
  Shown in the integration run on `main` with every variant built through the helper and one suite at a time
  (`local/tmp/way-merge11/RESULT.md`, not tracked): everything wave 10 ran, plus the consent host
  tests, the desktop suite, the second red-team battery (no open finding), the release key
  retirement test, the variant helper's self-test and the release sequence on the final scripts. Not
  clean: the first red-team battery's consent-limits fixture fails when the eight earlier issuers
  fill the eight per-minute rate accounts (twice in eleven runs; how many earlier issues succeed
  varies with timing, as it did on the wave 9 and 10 kernels; the suite's re-run passed), and the
  Secure Boot image's UEFI and BIOS walks failed three times in fourteen runs at two different steps
  ("approval withdrawn" after an approved card; the AI-off install's `ai` not answering "AI is
  off"), cause not found; later runs of both modes passed. Open items are under the wave 11 entries
  of `local/tmp/review/FOLLOWUPS.md` (not tracked).
- **Wave 12 on `main`.** Kernel `main` was at `a28e212b8` until wave 13: the two reviewed branches merged
  linearly (seven commits), the second rebased onto the first with an identical patch. The kernel
  leftovers of the red-team passes that this wave took up are closed (the routes left by decision
  to file permissions, Landlock and namespaces stay as `way-lsm.md` lists them). An agent is refused the groups of the process-event
  connector (`REFUSE_KERNEL`, name `connector`) and taking a loaded kexec image away with
  `kexec_file_load(KEXEC_FILE_UNLOAD)` (a new hook; `REFUSE_KERNEL`, name `kexec`). An agent's
  fanotify group is made without `CAP_SYS_ADMIN`'s powers, so its events name no other process
  and carry no file: the call goes on, with a `REFUSE_WATCH` record whose `arg` is the new
  `WAY_AUDIT_WATCH_GROUP` (4). A record's uid and euid are stamped from the task's own
  credentials, not from ones a filesystem lent it. The audit limit's one free naming a round
  belongs to the pool, not to its account, and the shared account names no agent free. A
  descriptor that names one thread is refused as a peer (`EINVAL`) by `WAY_IOC_PEER` and by every
  consent call that names a peer, on its flag, before any lookup. The audit verifier names all 28
  record kinds of the header; the merge adds none. In the outer repository: the two image races
  that the Secure Boot walk investigation found are fixed (the session loop no longer ends a
  consent session on a reading of the seat taken before the kiosk stopped; the answer units start
  only once the broker has made `/run/way-ask`); the audit log takes a set of attestation-key
  pins, judged per boot, so a rotated key does not condemn the archive (a boot whose key is not
  in the set is weak, and an unknown key is never accepted through the live TPM alone), states
  the kernel's dropped events per subject (agent pools included), and on a live retry reads only
  the appended frames, scanning what it had read once more at the end; the release audit
  judges every PE file and kernel module of every filesystem by content, under every name a file
  has, initrd modules included, each against the kernel that owns it, and counts a vendor anchor
  only when `tools/release/vendor-anchors.sha256` pins it; the red-team batteries were made
  honest: a case that did not run, a fixture that broke or a call that failed no longer prints a
  pass, and much of the first battery ran for the first time. `kernel/series/` has 37 patches
  against `base-v7.3.4`; applied to the published tarball they give the tree of `main`. Shown in the integration run on
  `main` with every variant built through the helper and one command at a time, 93 commands, none
  failed and none re-run (`local/tmp/way-merge12/RESULT.md`, not tracked): everything wave 11
  ran, with way-lsm also in its `routes` and `kunit` modes (KUnit 13 of 13 and the audit limit's
  2 of 2); the host tests added in this wave; fresh standard, agentic and Secure Boot images with
  their walks, the Secure Boot walk in its three modes and three more each in BIOS and UEFI at
  two guest CPUs (nine of nine passed; neither wave 11 failure came back); the release sequence,
  whose audit of the real image refuses nothing; and last the red-team batteries: the first
  battery three times in a row with `consent_pidfd_games` held and no finding, the combined
  battery on the red-team and engine kernels, the engine sweep failing when one of its groups is
  made to fail, and the second battery whole and by groups with no open finding and the agent's
  `KEXEC_FILE_UNLOAD` refused `EPERM`. What stays `NOTRUN` on today's variants, each named by the
  judges: the binfmt module request (inconclusive errno), `lsm/agent-alg` (no `AF_ALG`),
  `lsm/agent-userns` and the unprivileged overlay (no user namespaces), `consent/table` (the
  per-user limit comes before the table fills), `decide/hostile` and `decide/queue` (no model
  bound), open by handle into tracefs (no handles there); the six engine groups run only on the
  engine kernel, which in turn builds neither fanotify, `kexec_file_load` nor the attention
  device. Open items are under the wave 12 entries of `local/tmp/review/FOLLOWUPS.md` (not
  tracked).

- **Wave 13 on `main`.** Kernel `main` is at `0d3c4405f`; `kernel/series/` has 53 patches against
  `base-v7.3.4`, and applied to the published tarball they give the tree of `main`. Merged in this
  wave: the hardened product configuration with its build guard and its check of the built
  kernels; the stricter test runner (every kernel record of priority 0 to 4 fails a boot unless
  `tools/kernel-log.allow` names it with a reason and a scope; every judged ending first flushes
  the kernel's rate limiter; the image walks check that each boot's audit serials are whole;
  controls prove that a flood at the wrong moment fails a walk); the security-module order
  `landlock,yama,ipe,way,apparmor,bpf` with two small patches to the kernel's audit code, so that
  Linux audit records keep the context of who acted, and `tests/way-lsmorder`, which asserts both
  in guests. Shown on the final tree in one integration run of 174 commands (the run's record
  is not tracked). Sixteen commands failed on their first
  attempt and none of those failures was the product's; each was explained from its log and has
  a passing rerun: two were gaps in the allow-list (a rare form of the kernel's report for a
  deliberate memory-limit kill; a test that another suite boots under a second name), closed
  together with a host check that derives every such name (`tests/way-tools/boot-names.py`); two
  were tests the stricter runner had left behind (the trusted-screen suite's list of failed
  units; a red-team fixture that did not hold its state, redesigned so that it holds by
  construction or ends with no verdict); the rest were the run's own setup, a wrong baseline in
  its queue, and timing in two screen walks. A sweep of 367 logs found no trap, crash or
  unaccounted kernel warning. Red-team batteries in that run, verdicts and not-run counted
  apart: the first, 40 held; the second passed in its normal mode and in its wedge and hand-off
  mode, with the probes that do not apply to the variant not run; the third, 13 legs held and 3
  not run; the fourth, 28 held; the fifth on the image, 8 held and 10 not run; no open finding
  and none failed. In several batteries a case that prints "not run" because its timing or setup
  did not come about was still counted as a pass at that time; that was fixed for the two audit-lag
  tests then, and for all five batteries on 2026-11-20 (goal 1 above). After the
  merge, per the lead's run on `main` (not tracked): the host self-tests, the dev kernel with
  `way-lsm` and `way-consent`, `tests/way-lsmorder` and the first-workload rebuild harness pass.
  Open items are kept in the project's follow-up list, which is not tracked.

- **After wave 13, on `main`** (outer repository only; kernel unchanged, `kernel/series/` still
  53 patches). The public-readiness stack: licence texts and notices, the component table, the
  provenance inventory, the licence-line check, the publish check, the history export tools, the
  security policy and the known limitations, the download-signing tools. The preview stack on the
  old base (decision 15): this project's kernels only, with a recovery tool; a root built from a
  pinned package list; the brand and its build-time check; the "AI not configured" mode; and the
  AI setup service, with which the owner configures a provider from the desktop session. Then the
  contribution terms, the Apache-2.0 interface headers of the services, and the two further rules
  of the licence-line check. The guest results of the preview stack and of the AI setup rest on
  the units' reports and the lead's runs, which are not tracked; each evidence folder's README in the
  tree says where its screenshots come from. Then the first part of the migration to Debian 13:
  the base selector and the Debian 13 base of the test instance, and the pin of its package
  indexes; then the desktop, the consent card and the trusted screens on the Debian desktop of
  the test instance (see "Toward the first release"). And the one rule of the red-team batteries: a case that did
  not run fails its battery.

- **A kernel fix after wave 13, on `main`** (2026-11-20). Kernel `main` is at `b6c5e03ee`;
  `kernel/series/` has 54 patches against `base-v7.3.4`. Patch 54 is in AppArmor's policy loader:
  the permission table of a profile is allocated with a fallback to vmalloc, so a large permission
  table loads when no run of contiguous pages is free. (The loader's other tables of that kind
  still needed one contiguous block, and the same evince profile set was refused again a day later
  for its transition table. On a unit branch, patches 60 to 64 give every table whose size is a
  count taken from the profile, and the strings the loader copies with its string helper, the
  fallback, set the xattr count only after its array exists, and carry upstream's fix of a leak on
  a refused string-table entry. The remaining copy that can pass 32 KiB in a profile that can
  load is the profile's name (a missing ancestor's name is the name of the profile made in its
  place), bounded at 64 KiB by the format; above 32 KiB such a load can be refused when memory is
  fragmented, and is then refused cleanly; the longest profile name the two bases ship is 44 bytes
  (Debian; 41 on Ubuntu). The namespace names and the directory name are contiguous copies too,
  below 9 KiB in any profile that can load; a longer one, which is then refused, can still ask for
  a large contiguous copy before its length is checked, so under fragmentation its refusal can say
  "out of memory" instead of "name too long".) `tests/way-apparmor` loads such a
  table with the page allocator made to fail, on a test-only kernel variant, and a broken table
  under the same condition; the product kernel configuration names the two injection options it
  uses as off (`tests/way-image/product_kernel_test.py`). The desktop payload of the test instance
  now fails, on both bases, when the kernel refused a profile during its package install or when
  the kernel's records of that install are not whole (`tools/instance/payloads/desktop/apparmor-loads.sh`,
  with a host test and an instance control). The run a kernel change needs (the series check, the
  module's suite, the audit and consent suites, the five red-team batteries on rebuilt kernels)
  was made on the unit's tree and compared with the record of the old base case for case, per
  the unit's report and the lead's re-run, which are not tracked.

## Waiting on the owner

- **A second machine with shared-memory graphics** for the GPU and NPU part of W2. Those tests can
  hang a machine and do not run on the development host.
- **WayOS2's encoder for intent routing.** Its engine runs the Julia-1 encoder, but it has no
  tokeniser for that model yet and no reference outputs to check against. Needed from the owner:
  go-ahead to fetch and build a reference stack (llama.cpp or the Python one), the licence
  decisions of WayOS2's spike SP10 for the model files, and the review of the 620 intent labels.
- **Facts for publication and the preview.** The choices are made (`DECISIONS.md`); what is
  still needed are facts only the owner has: the role address for security reports and who
  monitors it; the two holders of the preview download key; the result of the name search
  on the target public name (decision 13); the
  brand's logo, palette, asset terms and home address, for which the files in `brand/` carry
  proposals; and confirmation of the proposed response times in `SECURITY.md` and of its
  sentence on good-faith research. The two statements about the origin of carried-over material were given on
  2026-11-19 (`PROVENANCE.md`).

## Notes that are not yet anyone's task

- `tools/run-vm.sh` with `WL_VM_TPM=1` does not work: the host's software TPM is confined by its AppArmor profile to paths outside this folder. The audit tests run a TPM emulator inside the guest instead (`kernel/configs/way-audit-vtpm.config`).
- The base is 7.3.4. Review it when the next long-term kernel is named.
- Host tools come from Debian 13 packages of the pinned snapshot unpacked under
  `local/toolroot-debian` (`tools/fetch-toolroot.sh`); `ccache` could be added the same way if
  per-unit kernel builds become slow.
