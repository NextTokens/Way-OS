# Status

Short and current. The plan is `PLAN.md`; this file says where the work stands.

## Work packages

| Id | State | Evidence or next step |
|---|---|---|
| W0 Base | **Done** 2026-11-13 | Linux 7.3.4 with our configuration builds in about five minutes and boots in a guest in under a second; three Rust sample modules load; `sh tools/run-vm.sh` reports PASS |
| W1 Governance core | In progress | Security module merged 2026-11-14: principals, rights that only shrink, agent restrictions, peer query on `/dev/way`; 19 guest tests and 13 KUnit cases pass (`sh tests/way-lsm/run.sh`). The old project's consent plane, prompt rules and action gate are ported to Linux behind a shim (`services/`), with identity from the kernel's peer credentials: 13 scenarios pass on the host, also under sanitizers (`sh tests/way-services/run.sh`); their rights, ticket and audit seams are stand-ins. Audit chain merged 2026-11-14: kernel-stamped records on a hash chain, extended into a TPM register (PCR 13), with per-principal flood limits and a verifier; 17 guest tests with a TPM, 16 without, 18 tamper tests pass (`sh tests/way-audit/run.sh`). In progress: consent tokens. Then: join the services to the kernel devices and run the whole path in the instance |
| W2 Memory | Waiting | Starts with a measurement that needs a second machine with shared-memory graphics |
| W3 Small model in the kernel | Starting | Integer engine and the old scorers, tested on the host first |
| W4 Loadable policy | Not started | |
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
