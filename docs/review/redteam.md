# Red-team review of the governance core

Unit `way-redteam`, 2026-11-15. The attacker is an unprivileged local user or
a confined agent inside the project's own guests; the target is the
governance core as `main` carries it (kernel `74626cdfd`, outer repository at
this unit's commit). Every attack ran inside a QEMU/KVM guest started by the
project's scripts; nothing ran on the development machine. No product code
was changed. The attack programs are in `tests/way-redteam/` (two batteries:
`guest/redteam.c` with `build.sh`, and `guest/rt_*.c` with `build-rt.sh`;
`run-rt.sh` runs both in one guest).

Severity, as the brief defines it:

* **S1** - breaks a stated guarantee, or lets an unprivileged user or agent
  crash or wedge the kernel or a privileged service.
* **S2** - the same only with unusual setup or root.
* **S3** - weaker than stated, or the documentation is wrong.

<!-- FINDINGS:SUMMARY -->

## What was attacked

### The kernel interfaces (both batteries, normal kernel)

`/dev/way` (peer query, audit status/read/emit), `/dev/way-consent` (the
whole ticket state machine), `/dev/way-engine`, `/dev/way-decide`,
`/dev/way-store` - as root, as uid 65534, and as minted agent principals:

* identity confusion: forked children, same-uid strangers, recycled pids,
  pidfd shapes (`PIDFD_THREAD`, `PIDFD_SELF_THREAD` `-10000`,
  `PIDFD_SELF_THREAD_GROUP` `-10001`), exec, threads, minting after issuing,
  user namespaces, `clone`/`setuid` transitions;
* ticket races: answer against withdraw against redeem (eight threads),
  redemption at and past the deadline, wrong secret/verb/hash burns, a
  redemption whose output copy faults, concurrent show/answer by different
  presenters, close-during-redeem;
* limits: one waiting ticket per user, four waiting globally, eight in the
  table, three issues per user per sliding minute, eight rate accounts;
* the audit chain: per-principal flood and its GAP accounting, ring wrap
  driven by many minted principals, an independent recomputation of every
  visible record's hash, concurrent emit/read hammering, emit and read edge
  cases (bad pointers, huge counts, out-of-range sequences, reserved fields);
* the engine: every single-bit mutation of a valid model file (checksum
  repaired, so the mutants are *valid* hostile files), every truncation,
  run-ioctl boundaries (`rows` 0/1/256/257, flags), `PROT_NONE` input and
  read-only output pages, run/load/unload churn from nine threads on one
  file, a signal during a multi-millisecond run, the access matrix before
  and after dropping `MODEL_USE`;
* the decision core: hostile requests (schema, version, count, approved
  mask, rule index, flags, deadline horizon, every `i32` extreme in every
  row), queue exhaustion and recovery, BIND without `MODEL_ADMIN`, BIND with
  foreign descriptors, an unprivileged caller;
* the store: object lifecycle, I/O while unpinned, pin/unpin imbalance, KV
  mapping refusal, GET/REGISTER of junk, seal-then-register-junk, the rights
  matrix;
* a fixed-seed fuzzer (xorshift64\*, seed `0x5245445445414d30`, 4000 rounds
  per device per thread) over every ioctl of every Way device, from root and
  from uid 65534, single- and multi-threaded: bit flips over valid templates,
  reserved-field dirt, wild and kernel pointers, crafted direction/size bits.

### The enforcement matrix (both batteries)

Module load from file and memory, module *requests* (socket families,
including `AF_ALG` binding an unknown algorithm), every `bpf(2)` command,
`ptrace` (attach, seize, TRACEME both ways), `/proc/<pid>/mem`, `process_vm_readv`
and `process_vm_writev`, `pidfd_getfd`, `pidfd_send_signal`, `kill`, `tgkill`,
`sigqueue`, `perf_event_open`, `F_SETOWN`/`F_SETSIG`/`O_ASYNC` signal
delivery across principals, `delete_module` by an agent, a setuid-root
helper exec'd by an agent, and the same operations from inside a user
namespace.

### The debug kernel

`kernel/configs/way-debug.config` (lockdep `CONFIG_PROVE_LOCKING`,
`CONFIG_DEBUG_ATOMIC_SLEEP`, KASAN, UBSAN with bounds/alignment/integer
overflow, `DEBUG_OBJECTS`, KMEMLEAK, `DEBUG_VM`, `DEBUG_CREDENTIALS`,
`PANIC_ON_OOPS`) over the existing suites (`way-lsm` normal, `way-audit`
notpm, `way-consent` normal) and over both attack batteries. Every warning
it printed is reported below.

<!-- DEBUG:RESULTS -->

## Findings

<!-- Each finding: what, where (file and line), how to reproduce (command),
     suggested fix, and severity. -->

<!-- FINDINGS:DETAIL -->

## What was tried and held

<!-- HELD -->

## Notes for the next units

<!-- NOTES -->
