# waylinux: the plan

Written 2026-11-13, the day the owner approved it. This is a working plan: it is
corrected as the work teaches us, and the code is the source of truth where they differ.

## 1. What this is

waylinux carries the innovative work of two earlier projects into a mature kernel:

- **WayOS**, a from-scratch operating system written over about eleven months (called
  `$WAYOS_OLD_TREE` here). Its thesis: the kernel owns the AI models, their tensors and their
  caches, meters and audits them, governs agents from below, and is a client of its own small
  scorers.
- **WayOS2**, a from-scratch Rust rebuild of it (`$WAYOS2_TREE`), now paused and kept
  resumable. It contributed a typed decision interface, a decision engine, signed model packs
  and consent as tickets and single-use tokens.

Both built their own kernel, and both spent most of their effort re-implementing what a mature
kernel already has. The old project's own documents put production readiness on its own kernel
years away. An examination on 2026-11-13 went through both trees piece by piece and found that
the distinctive work can move, most of it into the Linux kernel itself and not onto a service
bolted on top. The owner chose that route, with one addition: an in-kernel path for a small
model.

## 2. Rules that are fixed

Each is an owner instruction.

1. **The hosting machine is never touched.** No root, no package installs, no kernel or module
   installs, no BPF or scheduler programs loaded, no settings changed, no power commands. The
   fork is built as an ordinary user and runs only inside virtual machines, bounded in memory,
   CPU and time. A hook (`.claude/hooks/guard.py`) refuses the common mistakes.
2. **Everything lives in this folder.** Build output, downloads, the kernel tree, guest images
   and scratch files go under `local/` or `linux/`, both untracked.
3. **The two earlier trees are read-only sources.** Code comes from them by one-time copies
   with a note of origin. Nothing here builds from, tests against or writes to them, and
   WayOS2 must stay resumable at any point.
4. **Built to be public.** No personal data, machine paths or host facts in tracked files or
   commit messages. Machine paths are variables whose values live in the untracked
   `local/paths.env`.
5. **Rust where it fits.** New code is Rust wherever the platform has an interface for it. In
   the kernel that means logic in Rust and C only where kernel Rust has no interface yet
   (section 5.3). Working C code carried from the old tree stays C until there is a reason to
   rewrite it.
6. **Carried from WayOS2's way of working:** nothing is built ahead of its first user; tests
   judge behaviour from outside the product and no test code ships in it; rules start loose
   and are tightened when a real problem shows the need; review is done in large batches and
   does not block early work.

7. **Free-form AI requests go to the model.** A catalog of words or tasks must never choose
   a command, tool, answer or action for the user. In terminal assistance the model proposes
   the tool and arguments. The user sees and approves its exact command before it runs.
   A system fact needs an observed measurement from the approved tool. Mark a missing
   measurement as unknown. Explicit tools remain available directly by name. A provider
   failure or declined approval must leave the proposed command unexecuted.

## 3. What is carried over, and where it lands

| Work | State in the earlier trees | Where it lands here | Carried as |
|---|---|---|---|
| Models as kernel resources | Real: registry, signature check, one shared copy, memory quota | In the kernel: a model store that verifies a model, keeps one copy and shares it with CPU, GPU and NPU | Design |
| KV cache freed under memory pressure | Real | In the kernel: purgeable buffers | Design and the old victim rules |
| Unified memory tiers | Second tier simulated; no benefit measured | In the kernel: reclaim and accounting for GPU memory; modes and dashboard next to it | Idea |
| Scorers on kernel decision paths | Wired; small linear models fitted to hand-written rules | In the kernel: loadable scheduling and telemetry policy, and the small-model path | Features, fixed-point maths, A/B gate |
| Agent identity, policy, quotas, audit | Identity, quotas and audit real; the policy check enforced nothing | In the kernel: a security module that mediates real operations; audit anchored in the TPM | Design |
| Consent | Real in user space (card rules, claim protocol); ticket and token core tested | Token in the kernel; prompt in a separate privileged session | Old rules and protocol; WayOS2 logic |
| Agent services, broker, AI shell, Ask Bar | Real: the working product | Next to the kernel, on GNOME | Code, behind a small shim |
| Language-model inference in ring 0 | Real, CPU only, slow | Next to the kernel, on GPU and NPU; a small model stays in the kernel (section 4.3) | Maths code |
| OS substrate of both projects | Real | Replaced by Linux and the distribution | Not carried |

## 4. Architecture

```
 next to the kernel   engine service (GPU, NPU, CPU) · model tools · agent gate and verbs
                      consent plane · provider broker · triggers and runbooks
                      shell `ai` command · Ask Bar and consent prompt on the desktop
 ------------------------------------------------------------------------------------
 in the kernel        way security module   principals, rights that only shrink, policy,
                                            quotas, consent tickets and tokens
                      audit chain           kernel-stamped records, extended into the TPM
                      model store           verified models, one copy, shared by descriptor;
                                            purgeable buffers for KV caches
                      decision core         typed decisions with a rule fallback; small-model
                                            engine, integer only
                      loadable policy       scheduling and telemetry scorers (BPF)
                      GPU memory patches    reclaim and accounting for shared memory
 ------------------------------------------------------------------------------------
 base                 Linux 7.3 (kernel/base.env) · Debian 13 user space · GNOME
```

### 4.1 Governance: the `way` security module

- **Principal.** Every task carries a principal: who it acts for, whether it is an agent, and a
  set of rights. Rights are inherited across fork and exec and can only shrink. A service can
  ask the kernel for the principal behind a peer it holds a descriptor for; it never trusts a
  field the peer sent.
- **Policy.** The module mediates real operations (files, programs, network, the model store,
  accelerator devices) for agent principals. This is the difference from the old tree, whose
  kernel policy check was consulted but could not refuse.
- **Quotas.** Agent limits are resource-control limits: memory, CPU, device memory, and counts
  of models and sessions.
- **Consent.** A ticket holds the verb, a hash of the arguments, the requester and an expiry.
  Approval mints a single-use token that the executor redeems against the verb and the hash.
  The state machine and the record-before-transition rule come from the earlier projects; the
  ticket logic is WayOS2's integer-only Rust core.
- **Audit.** Each governance decision is a kernel-stamped record on a hash chain that is
  extended into the TPM, so that history cannot be rewritten unnoticed, even by root.
- **The prompt.** The consent card is shown by a small privileged program in its own session,
  the way a login screen is separated from user sessions. The kernel cannot draw it: Linux
  never lets kernel code take the screen from a running compositor. Agents are confined away
  from the desktop's input-injection paths, or they could press their own approve button.

### 4.2 Memory: the model store

- A model file is verified by the kernel, loaded once, and handed out by descriptor. The CPU
  maps it, the GPU driver imports it without copying, and the NPU driver accepts the same
  buffer. No one has run that whole path yet: **it is measured on a stock kernel first.**
- KV caches live in purgeable buffers. Under memory pressure the kernel frees the coldest idle
  ones first and never one that is in use; the runtime rebuilds a freed cache. These are the old
  tree's rules.
- GPU memory on shared-memory machines sits outside reclaim and outside per-group accounting
  today. Closing that is driver work in C, adopted from upstream where patches already exist.
- Memory modes and the dashboard need no kernel code.

### 4.3 AI in the kernel

- **Decision core.** Kernel policy points ask typed questions and get a choice from a
  rule-approved set, with an explicit abstain and a rule fallback on every failure. The model is
  advice; it never becomes a permit. A site that cannot show an effect against its rule runs in
  shadow mode.
- **Small-model engine.** A model small enough to answer inside the kernel's limits runs in the
  kernel: integer arithmetic only, in Rust, in bounded slices. It starts with the old tree's
  scorers and grows only as far as measurement allows. The gate is harm, not speed: scheduling
  latency in the guest must not get worse while the engine runs.
- **Loadable policy.** Scheduling and security-telemetry scorers are BPF programs, which run
  inside the kernel and fall back to the default if they misbehave.
- **Large models** run next to the kernel, where the GPU and NPU can be used, on the
  kernel-owned model and cache objects. The engine interface does not depend on where the
  engine runs.

### 4.4 Next to the kernel

The old tree's working services are ported as code behind a shim that supplies their message
passing and the caller's kernel-attested identity: the agent gate and verb registry, the
consent plane, the provider broker, triggers and runbooks, the labelled `ai` command for the
shell, and the Ask Bar. Standard parts of the old user space (C library, init, utilities,
terminal, toolkit) are replaced by the distribution's.

## 5. The fork

### 5.1 Layout

| Path | What |
|---|---|
| `linux/` | The kernel tree, its own git repository (untracked here). `main` is this project's work; tag `base-v7.3.4` marks the published release. |
| `kernel/base.env` | The upstream release and its hash, and the Rust toolchain. |
| `kernel/configs/` | Configuration fragments merged over the kernel's defaults. |
| `kernel/series/` | `main` exported as patches against tag `base-v7.3.4`, refreshed at each milestone so the work survives the loss of `linux/` and can be reviewed and rebased. |
| `tools/` | Fetch, build and guest scripts. |
| `local/` | Tool root, downloads, build output, guest images, scratch (untracked). |

### 5.2 Where our code goes in the tree

- `security/way/`: the security module, consent, audit.
- `drivers/way/`: the model store, the decision core and the small-model engine.
- Patches to existing files are kept few and small, each with its reason. Where upstream has a
  patch series for the same gap, we carry that series instead of writing our own.
- Everything in the kernel tree is GPL-2.0-only, as the kernel requires. Code outside it is
  GPL-3.0-or-later, as in both earlier projects.

### 5.3 Rust and C in the kernel

Kernel Rust has interfaces for character devices, files, pages, credentials, work queues,
locking and user access. It has none yet for security-module hooks, keys, shrinkers or buffer
export, and it has no floating point. So:

- **Rust:** the logic: ticket and token state machines, rights, the decision core, audit record
  formats, model-pack validation, the small-model engine, and device front ends.
- **C:** registration glue where no Rust interface exists (security hooks, buffer export,
  shrinkers), patches to existing C drivers, and BPF programs.

### 5.4 Keeping up with upstream

The base is a pinned stable release. Moving to a newer release is its own piece of work: create
a new base tag, rebase `main`, rebuild, rerun the guest tests, and re-export the series. The base
is reviewed when the next long-term kernel is named. Kernel units use temporary `tmp/<unit>`
branches from `main` in `.worktrees/<unit>`; the lead merges each into `main`, then removes its
worktree and branch.

## 6. Work packages

Since 2026-11-18 the work is organised by release goals and stages: see `ROADMAP.md`. The work
packages below are how the capabilities were first built, and each now serves a goal there: W0, W1
and W3 serve goal 1 (the kernel governs agents and models); W2 serves goal 1 (the model store) and,
for its GPU and NPU part, goal 7 after the first release; W4 is after the first release; W5 and W6
serve goal 3 (an installable system).

A package is done when its gate is shown working in a guest.

| Id | Delivers | Gate |
|---|---|---|
| W0 | Base: repository, guard, tool root, pinned kernel, build and guest scripts | The forked kernel boots in a guest and loads a Rust module |
| W1 | Governance core: principals and rights, a first enforced policy, consent tickets and tokens, the audit chain with a software TPM; the ported agent gate and consent plane as first user | An agent that tries to exceed its quota, act without a redeemed token, or alter its audit trail is refused by the kernel, and the chain shows the attempt |
| W2 | Memory: measurement of single-copy sharing on a stock kernel; the model store; purgeable KV buffers; GPU memory reclaim and accounting | One copy of a model serves CPU and GPU; a purged cache is rebuilt without error; needs real shared-memory hardware for the GPU part |
| W3 | Kernel-resident small model: the integer engine, the decision core, the old scorers as first models | Same decisions as the reference on the host; no measurable harm to scheduling latency in the guest; otherwise it stays experimental |
| W4 | Loadable policy: scheduling and telemetry scorers, in shadow mode first | Each scorer beats the kernel's default on a recorded workload, or stays in shadow and says so |
| W5 | Instance and desktop: a distribution guest running this kernel, the engine service, the `ai` command, the Ask Bar and the consent prompt on GNOME | The old acceptance walk, restated for this system, passes on the instance |
| W6 | An installable image | Install, first boot and the walk on a clean machine |

W1 and W3 start first: both are kernel work that a guest can test without special hardware. W2
starts with its measurement. W5's instance is needed as soon as W1 has user-space services to
run.

## 7. What is unproven

- **Benefit of the scorers and of unified memory.** In the earlier trees the scorers were
  fitted to synthetic data and unified memory was never measured. Each must beat a strong
  default on real workloads here.
- **One copy of weights across CPU, GPU and NPU.** Possible on paper; one field experiment was
  slower. Measured before any kernel code is written for it.
- **A small model in the kernel.** Measured in-kernel networks elsewhere stop near ten thousand
  parameters. How far an integer engine can go without harming the system is the question W3
  answers.
- **Upstream is moving in the same areas** (GPU memory accounting, out-of-memory hooks, a Rust
  security-module interface). We track it and adopt it instead of duplicating it.

## 8. What needs the owner

- A second machine with shared-memory graphics before the GPU part of W2. Guests are enough
  for everything else.
- When this repository becomes public. It exists on GitHub since 2026-11-18, private for now, and
  is written as if it were public already. The other decisions that wait for the owner are listed
  in `ROADMAP.md`.
- Confirmation of the licence split in section 5.2.
