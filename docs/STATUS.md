# Status

Short and current. The plan is `PLAN.md`; this file says where the work stands.

## Work packages

| Id | State | Evidence or next step |
|---|---|---|
| W0 Base | **Done** 2026-11-13 | Linux 7.3.4 with our configuration builds in about five minutes and boots in a guest in under a second; three Rust sample modules load; `sh tools/run-vm.sh` reports PASS |
| W1 Governance core | In progress | Security module merged 2026-11-14: principals, rights that only shrink, agent restrictions, peer query on `/dev/way`; 19 guest tests and 13 KUnit cases pass (`sh tests/way-lsm/run.sh`). The old project's consent plane, prompt rules and action gate are ported to Linux behind a shim (`services/`), with identity from the kernel's peer credentials: 13 scenarios pass on the host, also under sanitizers (`sh tests/way-services/run.sh`); their rights, ticket and audit seams are stand-ins. Audit chain merged 2026-11-14: kernel-stamped records on a hash chain, extended into a TPM register (PCR 13), with per-principal flood limits and a verifier; 17 guest tests with a TPM, 16 without, 18 tamper tests pass (`sh tests/way-audit/run.sh`). Consent tokens merged 2026-11-14: `/dev/way-consent` binds an approval to the verb, the argument hash and the requester's kernel identity, redeemable once, every step recorded on the chain before it happens (77 host tests; guest scenarios `sh tests/way-consent/run.sh`). Next: join the ported services to these devices and run the whole path in the instance |
| W2 Memory | Waiting | Starts with a measurement that needs a second machine with shared-memory graphics |
| W3 Small model in the kernel | In progress | Engine merged 2026-11-14 (`/dev/way-engine`, Rust, integer only): the old scorers reproduced, 21 models and 2,108 golden cases bit-exact in the guest. Measured, and re-measured on the merged code: with its reschedule points, models up to 16 million parameters run flat out on every CPU with no harm to other tasks' wake-up times (median 7 to 8 us against 6.6 us for a user-space loop); without them, harm from about 100,000 parameters. Next: the decision core that calls it |
| W4 Loadable policy | First result 2026-11-14: **no benefit; nothing ships** | `scx_way` (a `sched_ext` scheduler built from the kernel tree's own tools, carrying the old project's scheduler scorer) works and is contained: switching, error and stall ejection back to the default scheduler pass in the guest (`sh tests/way-sched/run.sh test`). Measured against Linux's default scheduler it loses badly on wake-up latency (median 1.3 to 1.6 ms against 0.06 ms) for at most 1% more throughput. Verdict: the default scheduler stays; `scx_way` is not loaded on a real system and the scorer remains an experiment. The same gate applies to every later scorer |
| W5 Instance and desktop | In progress | Instance works 2026-11-14: Ubuntu 26.04 user space boots on this kernel in about 4 s with no failed unit and runs a judged payload (`sh tools/instance/run-instance.sh tools/instance/payloads/gate`); a GNOME desktop disk boots to a session. Next: the services, the `ai` command, the Ask Bar and the consent prompt in it |
| W6 Image | Not started | |

## Notes that are not yet anyone's task

- Rust debug strings in the kernel image carry the absolute source path of the build tree
  (seen in the `rust_print` sample's output). Before any image is published, build from a
  neutral path or add a path remap for Rust.
- `tools/run-vm.sh` with `WL_VM_TPM=1` does not work: the host's software TPM is confined by its AppArmor profile to paths outside this folder. The audit tests run a TPM emulator inside the guest instead (`kernel/configs/way-audit-vtpm.config`).
- The base is 7.3.4. Review it when the next long-term kernel is named.
- Host tools come from distribution packages unpacked under `local/toolroot`; `ccache` could
  be added the same way if per-unit kernel builds become slow.
