# Red-team review of the governance core

Unit `way-redteam`, 2026-11-15. The project's one red-team pass over the
claims of `docs/PLAN.md` section 4.1 and the interface pages. Nothing here
blocks anything; findings are for the next batch. No product code was
changed.

Everything attacked ran inside QEMU guests started by the project's scripts
(`tests/way-redteam/run.sh`, `tests/way-redteam/run-rt.sh`, both through
`tools/mk-initramfs.sh` and `tools/run-vm.sh`), from a kernel built from
`linux/` `main` with the unit's fragments. Nothing ran on the host.

## Status of this document

* Static review findings below are from reading `security/way/`,
  `drivers/way/`, `services/`, `desktop/prompt/` and `image/guest/`.
* Guest runs: **not made** — the wave-8 integration gate
  (`local/tmp/lead/integration-running`) was up for this unit's whole
  session (polled continuously from about 11:35 to past 14:18), and the
  phasing rule forbids building kernels or starting guests while it
  exists. Both attack batteries are built (host compile check only) and
  every run command is ready; the kernel build and the three runs below
  are all that remains. Until then every finding is marked *static only*:
  the code says what will happen, the guest has not said it.
* The debug-kernel section reports what `kernel/configs/way-debug.config`
  prints over the existing suites once that run could be made.

## Findings

Severity: **S1** breaks a stated guarantee, or crashes/wedges the kernel or
a privileged service from an unprivileged user or agent; **S2** only with
unusual setup or root; **S3** weaker than stated, or documentation wrong.

### RT-1 (S2) — an unprivileged user can flood the audit chain without an
admission limit, through agent minting

* **What.** A successful `WAY_OP_MINT_AGENT` writes a `MINT` audit record
  that is exempt from the per-principal admission limit
  (`WAY_AUDIT_HOW_NO_LIMIT`). Every task holds `WAY_RIGHT_MINT` until an
  ancestor drops it, and a plain `fork()` child is a fresh non-agent that
  may mint. An unprivileged user can therefore loop `fork(); mint; exit;`
  and put one record on the chain per iteration with **no rate limit at
  all**: not the 100/10-per-second principal budget, not the consent issue
  rate, nothing.
* **Where.** `linux/security/way/attr.c:108` (`way_audit_write(...,
  WAY_AUDIT_HOW_NO_LIMIT ...)`), `linux/security/way/audit_limit.c`
  (the limit that is skipped), `linux/security/way/audit.c` (ring of 4096).
* **Why it matters.** `docs/interfaces/way-audit.md` describes pushing
  history out of the ring as something root can do and "takes many
  principals because of the limit". Any local user can do it in seconds:
  the ring (4096 records) wraps, other principals' records leave the ring
  early, and the persistent collector falls behind, producing collector
  GAPs — an availability attack on audit history retention that the
  documentation prices as a root capability. Chain integrity itself holds
  (hashes, GAP accounting); this is a retention/DoS weakening, not a
  forgery.
* **Reproduce.** `sh tests/way-redteam/run.sh normal` → the
  `mint_flood_unthrottled` attack (1.5 s of fork+mint as uid 1610; the
  suite prints the measured record count and ring advance), or the rt
  battery's mint-driven ring wrap.
* **Suggested fix.** Charge `MINT` records to the *minting* (pre-mint)
  principal's admission account instead of nobody, or give `MINT` its own
  per-uid rate (minting is rare in legitimate use: one per agent start).
  State: *static only, guest run pending*.

### RT-2 (S3) — on a default boot every task holds every Way right: the
kernel ABI alone does not keep one user's session away from another's card

* **What.** Rights are a ceiling inherited by everything
  (`docs/interfaces/way-lsm.md`: "Nothing does that yet"). With the device
  nodes at their built-in mode 0666 (`security/way/consent/` registers
  `/dev/way-consent` 0666; `/dev/way` likewise), an ordinary task of user B
  holds `CONSENT_PRESENT`, can `READ`, `SHOW` and `ANSWER` user A's waiting
  ticket (deny it, approve it), and holds `AUDIT_READ`/`AUDIT_WRITE` over
  the whole chain. The shipped image blocks this only with DAC (udev
  0660 root:way-requesters, `image/guest/provision-prompt.sh:34-35`) plus
  each launcher dropping rights; the kernel layer beneath that policy
  enforces nothing about *who* may present a card beyond the right bit.
* **Where.** `linux/security/way/consent/way_consent_main.rs` (`answer()`:
  any `PRESENT` holder answers any ticket), `setup.c` (first task holds
  all rights), the udev rule that is the only thing standing between a
  desktop user and every ticket.
* **Why it matters.** The stated guarantee "user B can never see or approve
  user A's card" is true on the image and false on the kernel interface
  the image is built over: one provisioning mistake (a missed udev rule, a
  mode change, a stray supplementary group) silently reopens it, and the
  consent LSM's own device would not notice. This is the documented
  ceiling-model gap, now with a reproduction.
* **Reproduce.** `sh tests/way-redteam/run.sh normal` →
  `foreign_presenter_default_rights` (uid 1899 reads, shows and denies uid
  1508's ticket on the test kernel).
* **Suggested fix.** Make the devices 0660 root:way-requesters in the
  kernel's own `miscdevice` mode (as consent's `register_with_mode` already
  allows) so the DAC policy ships with the kernel, and/or bind `ANSWER` to
  a presenter nominated per ticket at `SHOW` time. State: *static only,
  guest run pending*.

### RT-3 (S2, pending guest confirmation) — a root-capability agent can
open system-wide perf events and observe other principals

* **What.** The LSM refuses `ptrace_may_access`-mediated tracing
  (`perf_event_open` on a *task* of another principal → EPERM), but
  `perf_event_open(pid = -1, cpu = n)` measures every task on a CPU with
  no ptrace check at all. An agent that execs a setuid-root binary keeps
  its `AGENT` flag and principal (verified: the flag survives exec), gains
  every capability, and can then sample other principals' instruction
  pointers, call chains and timing through a system-wide event.
* **Where.** `linux/security/way/enforce.c` (the `ptrace_access_check`/
  `bpf`/module matrix: no perf hook), `include/uapi/linux/way.h` rights.
* **Why it matters.** "An agent cannot trace another principal" holds for
  the ptrace path only. This needs an unusual setup — an agent granted
  root capabilities, exactly what the W1 root-capability probe does —
  so S2, not S1.
* **Reproduce.** `sh tests/way-redteam/run.sh normal` → `capagent_root`
  group, `agent_systemwide_perf` attack.
* **Suggested fix.** Refuse `perf_event_open` without a target task for
  agents (a `perf_event_open` LSM hook does not exist; the call goes
  through `security_perf_event_open`, which the module can implement), or
  document that CAP_PERFMON must never reach an agent. State: *static
  only, guest run pending*.

### RT-4 (S3) — `delete_module` is outside the enforcement matrix
(documented, kept as a finding for the record)

* `way-lsm.md` lists module *unloading* as not covered. The rt battery
  probes it (`RT-LSM-1`): an agent calling `delete_module` is refused by
  capability checks only, not by the Way module. Agreed with the
  documentation; recorded so the next batch decides. State: *static, guest
  run pending*.

## What held (attacks the kernel refused)

Pending guest runs; the batteries encode each of these as an attack that
must be refused, and the run log will fill this section in:

* cross-principal `pidfd_open`, `kill`, `pidfd_send_signal`,
  `process_vm_readv/writev`, `/proc/<pid>/mem`, `pidfd_getfd`,
  `ptrace ATTACH` and `TRACEME` from an agent — even after exec of a
  setuid-root binary with full capabilities;
* `bpf(2)` every command, `init_module`/`finit_module`, module autoload
  through a socket family and through an unknown binary format;
* `F_SETOWN` to another principal's task + I/O signal (silently not
  delivered, and recorded);
* consent: single-use redemption under an eight-way race; wrong
  secret/verb/hash burns the approval once; a forked child, a same-uid
  stranger, a recycled pid and an exec'd image are not the requester; a
  dead or zombie requester pidfd is refused; redemption past the deadline
  is refused; the waiting/table/rate limits hold; malformed structures
  are refused with the documented errnos;
* audit: the 100-then-10/s admission limit with exact GAP accounting;
  ordered hole-free reads while the ring is churning; USER records cannot
  name another subject.

## The debug kernel

`kernel/configs/way-debug.config` carries `CONFIG_PROVE_LOCKING`,
`CONFIG_DEBUG_ATOMIC_SLEEP`, UBSAN (all checks), `DEBUG_CREDENTIALS`,
`DEBUG_LIST`, `DEBUG_OBJECTS` and friends. It deliberately carries **no
KASAN**: on this GCC toolchain `CONFIG_RUST` depends on `!KASAN`
(`linux/init/Kconfig`: `depends on !KASAN || CC_IS_CLANG`) and no clang is
in the tool root. With KASAN=y, `olddefconfig` silently drops `RUST=y` and
with it `WAY_CONSENT`, `WAY_ENGINE` and `WAY_DECIDE` — the governance core
under review — and `tools/build-kernel.sh` then correctly refuses the
build ("the final configuration does not match its fragments"). This is
the same failure an earlier attempt of this unit hit
(`local/tmp/way-redteam/build-debug.log`). KASAN coverage would need a
clang toolchain, which the rules do not allow fetching.

Debug runs over the existing suites (`sh tests/way-redteam/run.sh debug`
and the same fragments over `tests/way-lsm`, `tests/way-audit`,
`tests/way-consent`): **pending the integration gate**. Every warning they
print will be listed here verbatim.

## Reproduction

Everything below is ready; only the gate kept it from running this session.

```sh
# kernel (once the integration gate is down)
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
WL_KERNEL_SRC=$PWD/linux WL_KERNEL_OUT=$PWD/local/build/kernel-way-redteam \
WL_KERNEL_FRAGMENTS="$PWD/kernel/configs/way-lsm.config \
  $PWD/kernel/configs/way-consent.config $PWD/kernel/configs/way-store.config \
  $PWD/kernel/configs/way-sak.config $PWD/tests/way-redteam/kernel.config" \
WL_JOBS=8 sh tools/build-kernel.sh dev

# both attack batteries in one guest (rt first, then redteam)
sh tests/way-redteam/run-rt.sh normal
# the first battery alone, and the existing suites on this kernel
sh tests/way-redteam/run.sh normal
sh tests/way-redteam/run.sh suites

# debug kernel: add kernel/configs/way-debug.config before the test fragment
WL_KERNEL_SRC=$PWD/linux WL_KERNEL_OUT=$PWD/local/build/kernel-way-redteam-debug \
WL_KERNEL_FRAGMENTS="$PWD/kernel/configs/way-lsm.config \
  $PWD/kernel/configs/way-consent.config $PWD/kernel/configs/way-store.config \
  $PWD/kernel/configs/way-sak.config $PWD/kernel/configs/way-debug.config \
  $PWD/tests/way-redteam/kernel.config" \
WL_JOBS=8 sh tools/build-kernel.sh dev
sh tests/way-redteam/run-rt.sh debug
```

The rt battery prints `WAY-RT ok` lines, `WAY-RT-OPEN <id>` for confirmed
weaknesses (the run still passes; the finding is the product) and
`WAY-RT FAILED` for harness trouble. The first battery prints
`WAY-REDTEAM HELD/ok/FINDING` lines the same way. Both suites exit zero
unless the harness itself breaks or the guest kernel log carries a splat.

## Session record

* Outer commits (branch `main`): the two batteries, the debug fragment,
  this report. Kernel source: **unchanged** (no branch, no worktree).
* Host checks run: `sh tests/way-redteam/build.sh` and
  `sh tests/way-redteam/build-rt.sh` (both compile; the rt battery with
  known warnings only, none on the attack paths).
* Not run, and why: every guest step above — the wave-8 integration gate.
  The existing suites (`way-lsm` normal, `way-audit` notpm, `way-consent`
  normal) could not be re-run either, for the same reason; no product code
  changed, so their last passing state on `main` stands.
* What the next unit needs to know: the batteries are ready to run as
  above; expect the `mint_flood_unthrottled` attack to confirm RT-1 and
  `foreign_presenter_default_rights` to confirm RT-2 within minutes of
  boot. The debug kernel cannot carry KASAN (see above); if KASAN is
  wanted, someone must first get a clang toolchain approved.
