# Status

Short and current. The plan is `PLAN.md`; this file says where the work stands.

## Work packages

| Id | State | Evidence or next step |
|---|---|---|
| W0 Base | **Done** 2026-11-13 | Linux 7.3.4 with our configuration builds in about five minutes and boots in a guest in under a second; three Rust sample modules load; `sh tools/run-vm.sh` reports PASS |
| W1 Governance core | **Gate passed** 2026-11-14 | On our kernel, in the Ubuntu instance (`sh tests/way-w1/run.sh`): the ported consent plane and action gate run on the real kernel devices; an agent with its own principal, Landlock rules and systemd limits asks to restart a service, the card is approved, the token is redeemed once and systemd restarts it; acting without approval, replaying a token or using another requester's approval is refused by the kernel; memory, task and CPU limits hold; module, BPF, cross-principal signal and trace are refused even with root capabilities; every transition and refusal is on the audit chain, verified against the TPM. Gaps: the presenter is a terminal program, the executor is trusted, audit is not yet collected persistently |
| W2 Memory | Waiting | Starts with a measurement that needs a second machine with shared-memory graphics |
| W3 Small model in the kernel | In progress | Engine merged 2026-11-14 (`/dev/way-engine`, Rust, integer only): the old scorers reproduced, 21 models and 2,108 golden cases bit-exact in the guest. Measured, and re-measured on the merged code: with its reschedule points, models up to 16 million parameters run flat out on every CPU with no harm to other tasks' wake-up times (median 7 to 8 us against 6.6 us for a user-space loop); without them, harm from about 100,000 parameters. Decision core merged 2026-11-14 (`/dev/way-decide` and `way_decide()`): typed questions, answers only from the rule-approved set, rule fallback on every failure, every decision audited; the old scorers are its first four schemas, all in shadow (12 host tests, 17 guest cases). No live kernel hook calls it yet |
| W4 Loadable policy | First result 2026-11-14: **no benefit; nothing ships** | `scx_way` (a `sched_ext` scheduler built from the kernel tree's own tools, carrying the old project's scheduler scorer) works and is contained: switching, error and stall ejection back to the default scheduler pass in the guest (`sh tests/way-sched/run.sh test`). Measured against Linux's default scheduler it loses badly on wake-up latency (median 1.3 to 1.6 ms against 0.06 ms) for at most 1% more throughput. Verdict: the default scheduler stays; `scx_way` is not loaded on a real system and the scorer remains an experiment. The same gate applies to every later scorer |
| W5 Instance and desktop | In progress | Instance works 2026-11-14: Ubuntu 26.04 user space boots on this kernel in about 4 s with no failed unit and runs a judged payload (`sh tools/instance/run-instance.sh tools/instance/payloads/gate`); a GNOME desktop disk boots to a session. The broker and the `ai` command are ported (`services/broker`, `services/ask`): answers labelled on every line, terminal controls neutralised, caller identity from the kernel, typed errors within deadlines (53 host checks, also under sanitizers); `ai` answers from a mock provider inside the instance. The Ask Bar and a graphical consent card run on GNOME in the instance on our kernel (`sh tests/way-desktop/run.sh`, driven by scripted keys and clicks, judged from screenshots): labelled answers; an approval clicked before 600 ms is refused, Enter denies, the verb's noun must be typed, the card stays above a fullscreen window, the service restarts exactly once; a confined agent cannot reach the session bus, the accessibility bus, the Wayland socket, the presenter socket or `/dev/uinput`. Gaps: the card is drawn by GNOME Shell, which is trusted (a separate prompt session is future work); no real provider yet |
| W6 Image | Not started | |

## Notes that are not yet anyone's task

- Rust debug strings in the kernel image carry the absolute source path of the build tree
  (seen in the `rust_print` sample's output). Before any image is published, build from a
  neutral path or add a path remap for Rust.
- `tools/run-vm.sh` with `WL_VM_TPM=1` does not work: the host's software TPM is confined by its AppArmor profile to paths outside this folder. The audit tests run a TPM emulator inside the guest instead (`kernel/configs/way-audit-vtpm.config`).
- The base is 7.3.4. Review it when the next long-term kernel is named.
- Host tools come from distribution packages unpacked under `local/toolroot`; `ccache` could
  be added the same way if per-unit kernel builds become slow.
