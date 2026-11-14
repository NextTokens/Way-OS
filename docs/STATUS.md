# Status

Short and current. The plan is `PLAN.md`; this file says where the work stands.

## Work packages

| Id | State | Evidence or next step |
|---|---|---|
| W0 Base | **Done** 2026-11-13 | Linux 7.3.4 with our configuration builds in about five minutes and boots in a guest in under a second; three Rust sample modules load; `sh tools/run-vm.sh` reports PASS |
| W1 Governance core | **Gate passed** 2026-11-14 | On our kernel, in the Ubuntu instance (`sh tests/way-w1/run.sh`): the ported consent plane and action gate run on the real kernel devices; an agent with its own principal, Landlock rules and systemd limits asks to restart a service, the card is approved, the token is redeemed once and systemd restarts it; acting without approval, replaying a token or using another requester's approval is refused by the kernel; memory, task and CPU limits hold; module, BPF, cross-principal signal and trace are refused even with root capabilities; every transition and refusal is on the audit chain, verified against the TPM. Gaps: the presenter is a terminal program, the executor is trusted, audit is not yet collected persistently |
| W2 Memory | CPU side merged 2026-11-14; GPU and NPU wait for hardware | Model store (`CONFIG_WAY_STORE`): a model file is accepted only with a valid fs-verity signature from the store's sealed keyring, held once and shared read-only by descriptor (four mappings of a 4 MiB model cost 4 MiB in total); the engine loads from it without copying, bit-exact on 2,000 golden cases. Purgeable buffers for KV caches: charged to the owner's memory cgroup, freed coldest first under pressure, never while pinned, purges audited (`sh tests/way-store/run.sh`). With the store present the engine refuses unsigned models from a user buffer; only test kernels (`CONFIG_WAY_ENGINE_TEST`) have a switch to allow them. Next: GPU and NPU import of the same buffer, on a second machine |
| W3 Small model in the kernel | In progress | Engine merged 2026-11-14 (`/dev/way-engine`, Rust, integer only): the old scorers reproduced, 21 models and 2,108 golden cases bit-exact in the guest. Measured, and re-measured on the merged code: with its reschedule points, models up to 16 million parameters run flat out on every CPU with no harm to other tasks' wake-up times (median 7 to 8 us against 6.6 us for a user-space loop); without them, harm from about 100,000 parameters. Decision core merged 2026-11-14 (`/dev/way-decide` and `way_decide()`): typed questions, answers only from the rule-approved set, rule fallback on every failure, every decision audited; the old scorers are its first four schemas, all in shadow (12 host tests, 17 guest cases). No live kernel hook calls it yet |
| W4 Loadable policy | First result 2026-11-14: **no benefit; nothing ships** | `scx_way` (a `sched_ext` scheduler built from the kernel tree's own tools, carrying the old project's scheduler scorer) works and is contained: switching, error and stall ejection back to the default scheduler pass in the guest (`sh tests/way-sched/run.sh test`). Measured against Linux's default scheduler it loses badly on wake-up latency (median 1.3 to 1.6 ms against 0.06 ms) for at most 1% more throughput. Verdict: the default scheduler stays; `scx_way` is not loaded on a real system and the scorer remains an experiment. The same gate applies to every later scorer |
| W5 Instance and desktop | In progress | Instance works 2026-11-14: Ubuntu 26.04 user space boots on this kernel in about 4 s with no failed unit and runs a judged payload (`sh tools/instance/run-instance.sh tools/instance/payloads/gate`); a GNOME desktop disk boots to a session. The broker and the `ai` command are ported (`services/broker`, `services/ask`): answers labelled on every line, terminal controls neutralised, caller identity from the kernel, typed errors within deadlines (53 host checks, also under sanitizers); `ai` answers from a mock provider inside the instance. The Ask Bar and a graphical consent card run on GNOME in the instance on our kernel (`sh tests/way-desktop/run.sh`, driven by scripted keys and clicks, judged from screenshots): labelled answers; an approval clicked before 600 ms is refused, Enter denies, the verb's noun must be typed, the card stays above a fullscreen window, the service restarts exactly once; a confined agent cannot reach the session bus, the accessibility bus, the Wayland socket, the presenter socket or `/dev/uinput`. The card can also run in its own privileged session (`desktop/prompt`, `sh tests/way-prompt/run.sh`): a dedicated account's kiosk compositor on its own virtual terminal; the user's session is frozen while the card is open and restored after; neither an unconfined process of the user nor a confined agent can draw on it, read it, send it input, switch terminals or answer it; if the prompt session cannot start, the card is denied and the failure audited. Gaps: no secure-attention key or unforgeable indicator, so a look-alike drawn in the user's own session can mislead a person (it can never obtain a token); single seat; session switching for several users is supervisor work still to do; no real provider yet |
| W6 Image | In progress | An installable test image and a walk on a blank virtual disk (unit `way-image`) |

Done 2026-11-14: the audit chain is kept across boots (`services/auditlog`, `sh tests/way-auditlog/run.sh`). A collector holding only AUDIT_READ appends every record to a journal that agents and users cannot write; records survive the ring wrapping and a power cycle, and the next boot links to the previous one; root altering, re-hashing, forging or truncating the journal is detected; a flood is reported as exact counts of dropped and overwritten records. Limits: the previous boot's TPM value is recorded unsigned (no TPM quote yet), and records written after the last collection before a power loss are lost uncounted.

## Waiting on the owner

- **Red-team review of the governance core.** The plan's batch review after W1. Codex refused it
  (its safety filter flagged it). Options: run it on Claude now, or after the Fable limit resets.
- **A second machine with shared-memory graphics** for the GPU and NPU part of W2. Those tests can
  hang a machine and do not run on the development host.
- **WayOS2's encoder for intent routing.** Its engine runs the Julia-1 encoder, but it has no
  tokeniser for that model yet and no reference outputs to check against. Needed from the owner:
  go-ahead to fetch and build a reference stack (llama.cpp or the Python one), the licence
  decisions of WayOS2's spike SP10 for the model files, and the review of the 620 intent labels.
- **A real model provider** for the `ai` path (the owner's key, used only by the owner, never in a
  test).
- **Licences and publishing:** confirm GPL-2.0-only in the kernel tree and GPL-3.0-or-later
  elsewhere; when and whether this repository and any image become public.

## Notes that are not yet anyone's task

- Rust debug strings in the kernel image carry the absolute source path of the build tree
  (seen in the `rust_print` sample's output). Before any image is published, build from a
  neutral path or add a path remap for Rust.
- `tools/run-vm.sh` with `WL_VM_TPM=1` does not work: the host's software TPM is confined by its AppArmor profile to paths outside this folder. The audit tests run a TPM emulator inside the guest instead (`kernel/configs/way-audit-vtpm.config`).
- The base is 7.3.4. Review it when the next long-term kernel is named.
- Host tools come from distribution packages unpacked under `local/toolroot`; `ccache` could
  be added the same way if per-unit kernel builds become slow.
