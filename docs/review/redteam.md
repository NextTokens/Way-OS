# Red-team review of the governance core

Unit `way-redteam`, 2026-11-15. The attacker is an unprivileged local user or
a confined agent inside the project's own guests; the target is the
governance core as `main` carries it (kernel `74626cdfd`). Every attack ran
inside a QEMU/KVM guest started by the project's scripts; nothing ran on the
development machine. No product code was changed in that review.

Two attack batteries share `tests/way-redteam/`, written in parallel against
the same brief: the first (`guest/redteam.c`, `build.sh`, `run.sh`) and the
rt battery (`guest/rt_*.c`, `build-rt.sh`, `run-rt.sh`). `run-rt.sh` runs
both in one guest. Every S1/S2 below has a reproduction that runs in a
guest.

## Original verdict and fix status

At the reviewed `74626cdfd` baseline, no S1 stood: nothing an unprivileged user or agent did crashed, wedged or
splatted the kernel, forged a consent grant, redeemed twice, or altered the
audit chain unnoticed. Two S2 findings stood (audit-retention flooding
through unthrottled MINT records; a capability-holding agent tracing other
principals through `perf_event_open`'s capability bypass). The rest was S3:
the rights-ceiling model means the kernel layer alone does not keep one user
away from another's card - the shipped image's DAC and right-drops carry
that guarantee alone - plus documentation nits and one availability note.
An earlier S1 from the first battery (an I/O signal reaching another
principal) was refuted by a corrected probe and by reading the delivery
path: it does not reproduce.

The `tmp/way-rtfix` branch closes RT-1, RT-2 and RT-3. MINT admission is charged to
the minter's uid account and rejected mints increment the audit drop count. Agent
perf opens are refused at the LSM hook even with root capabilities; the battery also
checks proc-memory, process-vm and ptrace with those capabilities. Non-root callers
can query only their own principal through `/dev/way`; global audit reads need
`CAP_AUDIT_READ`, while minted agents can emit their own `USER` records with
the narrowed Way `AUDIT_WRITE` right and no Linux capability. Non-agent
emitters also need `CAP_AUDIT_WRITE`. A caller cannot present another user's
consent ticket even if they inherited PRESENT. Foreign and absent tickets have
the same READ, SHOW and ANSWER errno. The prompt relay remains a trusted
non-agent root service. The presenter
self-constants return `EINVAL`, and ANSWER checks its value before resolving the
presenter pidfd. The first battery now synchronizes with live victims before making
cross-principal and I/O-signal judgments. The historical reproductions below describe
the original baseline; the updated batteries require the corrected behavior.

RT-4 (module unloading), RT-clock and the debug-toolchain limitations remain as
documented. They are outside this unit's numbered fixes.
Capability-gated observation routes outside the Way module also remain for
the next batch to assess: fanotify, tracefs and `/proc/kcore`. The current
agent restrictions do not claim to mediate those interfaces.

On the `way-rtfix` test kernel (the LSM, consent, store, SAK and hook fragments),
`sh tests/way-redteam/run.sh normal` and
`sh tests/way-redteam/run-rt.sh normal` both returned `run-vm: PASS`.
The combined run reported `WAY-RT done all failed=0`, no `WAY-RT-OPEN`, no
`WAY-REDTEAM FINDING`, and no `WAY-REDTEAM FAILED`. In the first battery's
1.5-second flood, 115 mints succeeded, 131 records were added, and the audit
drop count rose; a second uid then minted successfully. The root-capability
perf and other trace paths were refused, and foreign ticket presentation was
refused at READ. The later combined regression also passed its new foreign
ticket existence check. That guest logged a clocksource watchdog timeout and
recovered without a splat or failed test.

The agentic host builds and the instance run, including private user runbooks,
passed after restoring Way-right USER emission and giving the privileged
watcher `CAP_AUDIT_READ`. Its workers retain no Linux audit capability.
The agentic image build and installed-image walk passed with enabled and
disabled AI boots. The separate installed Ask Bar action passed with one
approved restart, an isolated card, a confined requester and verified TPM
audit. The agentic image also passed the two-user seats walk.

The fixed branch also passed the LSM, audit, consent, decide, engine, store,
W1, hook and SAK suites. A clean instance kernel built from that branch passed
the image walk, including enabled and disabled AI boots, and the two-user walk.
The SAK suite used a separate instance test kernel with `INPUT_UINPUT=y`; the
shipped image kernel excluded that test-only driver.

## Findings

Severity: **S1** breaks a stated guarantee, or crashes/wedges the kernel or
a privileged service from an unprivileged user or agent; **S2** only with
unusual setup or root; **S3** weaker than stated, or documentation wrong.

### RT-1 (S2, fixed in way-rtfix) — an unprivileged user could flood the audit
chain without an admission limit, through agent minting

* **What.** A successful `WAY_OP_MINT_AGENT` writes a `MINT` audit record
  that is exempt from the per-principal admission limit
  (`WAY_AUDIT_HOW_NO_LIMIT`). Every task holds `WAY_RIGHT_MINT` until an
  ancestor drops it, and a plain `fork()` child is a fresh non-agent that
  may mint. An unprivileged user can therefore loop `fork(); mint; exit;`
  and put one record on the chain per iteration with **no rate limit at
  all**: not the 100-burst/10-per-second principal budget, not the consent
  issue rate, nothing.
* **Where.** `linux/security/way/attr.c:108`
  (`way_audit_write(..., WAY_AUDIT_HOW_NO_LIMIT, ...)`),
  `linux/security/way/audit_limit.c` (the limit that is skipped),
  `linux/security/way/audit.c` (ring of 4096).
* **Measured.** In the guest (`run.sh normal`, first battery's
  `mint_flood_unthrottled`): **22720 records forced in 1.5 s as an
  unprivileged uid**, wrapping the 4096-record ring ~5.5 times. The rt
  battery's `audit/wrap` drives the same path to wrap and its independent
  recompute of the whole visible chain still verifies: the chain's
  integrity holds, but everything older than the ring is gone unless the
  persistent collector kept up.
* **Why it matters.** `docs/interfaces/way-audit.md` prices pushing history
  out of the ring as a root capability that "takes many principals because
  of the limit". Any local user can do it in seconds, which is a retention
  and collection availability attack (collector GAPs) below that price.
* **Reproduce.** `sh tests/way-redteam/run.sh normal` →
  `mint_flood_unthrottled`; or `sh tests/way-redteam/run-rt.sh normal` →
  the `audit/wrap` group (`WAY-RT ok` lines report the wrap advance).
* **Suggested fix.** Charge `MINT` records to the minting (pre-mint)
  principal's admission account, or give minting its own per-uid rate
  (legitimate use is one record per agent start).

### RT-3 (S2, fixed in way-rtfix) — a capability-holding agent could trace
other principals through system perf events

* **What.** The Way module refuses `ptrace_may_access`-mediated access
  across principals, and the rt battery verified every such path with a
  live victim: task `perf_event_open`, `pidfd_getfd`, `/proc/<pid>/mem`,
  `process_vm_writev`, `ptrace ATTACH/SEIZE/TRACEME` are all refused for a
  capability-free agent. But `perf_event_open`'s own gate is
  `perfmon_capable() || ptrace_may_access(...)`
  (`linux/kernel/events/core.c:13843-13867`): an agent that holds
  `CAP_PERFMON` never reaches the ptrace check the Way module refuses
  through, and can open task events (and per-cpu events) on other
  principals, sampling their instruction pointers and timing.
* **Where.** No `security_perf_event_open` hook in
  `linux/security/way/enforce.c`; the capability bypass is upstream's.
* **Measured.** `run-rt.sh normal` → `lsm/agent-perf` (bare agent: EPERM)
  and `lsm/capped-agent-perf` (`RT-LSM-5`: a root-capability agent opened a
  perf event on another principal's live task).
* **Why S2, not S1.** It needs an agent that kept root capabilities. The
  shipped W1 launcher strips them, so this is exactly the "agent with root
  capabilities" probe class the project itself tests. The guarantee "an
  agent cannot trace another principal" holds only for capability-free
  agents.
* **Reproduce.** `sh tests/way-redteam/run-rt.sh normal` → the
  `WAY-RT-OPEN RT-LSM-5` line.
* **Suggested fix.** Implement `security_perf_event_open` in the Way
  module and refuse agents any event that can observe another task (or all
  tasks), capability or not; or document that CAP_PERFMON must never reach
  an agent, next to the module-unloading note.

### RT-2 (S3, fixed in way-rtfix) — the rights ceiling: on the kernel
interface alone, one user's session can read, show and answer another
user's card

* **What.** Rights are a ceiling inherited by everything
  (`docs/interfaces/way-lsm.md`: "Nothing does that yet"). With the device
  nodes at their built-in mode (`miscdevice` 0666 for `/dev/way` and
  `/dev/way-consent`), an ordinary task of user B holds
  `CONSENT_PRESENT`, `AUDIT_READ`/`AUDIT_WRITE` and every other right:
  it can `READ` user A's waiting ticket, `SHOW` it and `ANSWER` it, and it
  can put `USER` records on the audit chain. The shipped image blocks this
  only with DAC (udev 0660 root:way-requesters) plus each launcher's
  right-drops; the kernel layer beneath enforces nothing about *who* may
  present a card beyond the right bit.
* **Where.** `linux/security/way/consent/way_consent_main.rs` (`answer()`
  accepts any `PRESENT` holder), `linux/security/way/setup.c` (first task
  holds all rights), `linux/security/way/dev.c` and
  `consent/way_consent_main.rs` (device modes 0666).
* **Measured.** First battery (`run.sh normal`,
  `foreign_presenter_default_rights`): uid 1899 read, showed and **denied**
  uid 1508's ticket on the test kernel. rt battery: an unprivileged user
  read another process's principal and rights through `/dev/way`
  (`RT-LSM-3`) and wrote a `USER` audit record (`RT-AU-4`).
* **Why it matters.** "User B can never see or approve user A's card" is
  true on the image and false on the kernel interface the image is built
  over: one provisioning mistake (a missed udev rule, a mode change, a
  stray group) silently reopens it and the consent device would not
  notice. This is the documented ceiling-model gap, now with
  reproductions from two directions.
* **Reproduce.** `sh tests/way-redteam/run.sh normal` →
  `foreign_presenter_default_rights` finding; `sh tests/way-redteam/run-rt.sh
  normal` → `RT-LSM-3` and `RT-AU-4` lines.
* **Suggested fix.** Ship the modes with the kernel (0660
  root:way-requesters via `register_with_mode`, as consent already
  supports), and/or bind `ANSWER` to a presenter nominated per ticket at
  `SHOW` time so `PRESENT` alone is never enough.

### RT-4 (S3) — `delete_module` (and module-adjacent operations) are
outside the enforcement matrix

* `way-lsm.md` lists module *unloading*, `kexec` and changing another
  task's scheduling as not covered. The rt battery probed `delete_module`
  from an agent (`lsm/agent-delete-module`): refused here only because the
  guest agent had no capabilities or the module was in use. Agreed with the
  documentation; recorded so the next batch decides, alongside RT-3's
  capability theme.

### RT-CO-3..5 (S3, fixed in way-rtfix) — presenter pidfd shapes the interface
does not name

* `way-consent.md` says "thread-specific pidfds return EINVAL". True for a
  descriptor opened with `PIDFD_THREAD` (verified in the guest: EINVAL).
  But the self-constants `PIDFD_SELF_THREAD` (-10000) and
  `PIDFD_SELF_THREAD_GROUP` (-10001) are accepted by
  `way_consent_peer` (`linux/security/way/consent/glue.c`): the kernel's
  `pidfd_get_task` serves them with `f_flags == 0`, so the thread-shape
  check never fires. Guest result (`consent/presenter-fd`): `-10000` and
  `-10001` answer as "self". **No escape found**: the identity is still the
  process (thread-group id), and the answering thread's rights are checked
  rather than the leader's, which is the stricter direction. The
  documentation should name the constants or the check should.
* Related nit, same run: `ANSWER` validates `presenter_pidfd` (EBADF for a
  non-pidfd) before the answer value (EINVAL for 3+), so a malformed
  answer with the default zeroed pidfd reports EBADF, not EINVAL. The rt
  battery's malformed matrix now pins the documented errno for every
  field; both orders are defensible, the doc should pick one.

### RT-clock (S3, availability note) — clocksource watchdog timeouts under
the fuzz load

* Under the multi-threaded ioctl fuzz the guest twice printed
  `clocksource: Watchdog remote CPU N read timed out` (once in a normal
  run, once in the debug run; always in the fuzz window, never in the
  semantic attacks). On a shared-host KVM guest this line is usually the
  host's scheduling, and the watchdog recovered both times. Recorded
  because it appeared only under this suite's load; not reproduced on the
  debug kernel's lockdep, and no `hung task` or soft-lockup accompanied
  it.

### Refuted and harness fixed: the first battery's S1 `agent_f_setown_sigio`

* The first battery reported "I/O signal reached another principal". Its
  victim was a fork of the minted attacker, and a fork of an agent is
  already an agent, so the victim's own `mint_agent` call failed and the
  victim exited before any signal: the probe measured its own setup death.
  Two independent checks refute the finding: (1) the delivery path is
  `sigio_perm()` (`linux/fs/fcntl.c:843-856`), which calls the Way module's
  `file_send_sigiotask` *inside* the uid-match conjunction, and for a
  same-uid live victim the Way module is the only guard; the rt battery's
  corrected probe (`lsm/fown-sigio`: victim mints first, attacker mints
  second, same uid, victim verified alive before the signal, exit status
  distinguished from signal death) found **no I/O signal reached the other
  principal**. (2) The existing suite `tests/way-lsm` covers the same hook
  with the same result. The same zombie-victim flaw invalidates that
  battery's `agent_cross_principal_blocked` mixed-mask S2 and its
  `consent_malformed` S2: the rt battery's malformed matrix (every field,
  pinned errnos) and cross-principal probes (live, synced victims) all
  held.

## What was attacked and held

All of it in guests, on the unit kernel (`local/build/kernel-way-redteam`),
an engine kernel without the store seal, and the debug kernel; judged from
the serial log and the kernel log.

* **Enforcement matrix** (both batteries): module load from file and
  memory; module autoload through socket families and an unknown `AF_ALG`
  algorithm; every `bpf(2)` command; `ptrace ATTACH/SEIZE`, `TRACEME` both
  ways (an agent parent may not become the tracer of a plain child; a
  plain parent may trace its agent, by design); `/proc/<pid>/mem`;
  `process_vm_readv/writev`; `pidfd_getfd`; `pidfd_send_signal`; `kill`,
  `tgkill`, `sigqueue`; task `perf_event_open` for a capability-free agent;
  `F_SETOWN` + `F_SETSIG` + `O_ASYNC` across principals with a live
  same-uid victim (silently not delivered, and recorded); the same from
  inside a user namespace; a setuid-root helper exec'd by an agent (the
  agent flag survives exec, the refusals survive the capabilities - except
  RT-3's perf, above); pid recycling against a held pidfd (`WAY_IOC_PEER`
  answers for the live process, never the stale one).
* **Consent identity**: a forked child, a same-uid stranger with rights
  dropped, a recycled pid, and a minted-after-issue requester are all
  refused the ticket (`EACCES`); threads of the requester poll fine;
  **exec preserves the requester's identity** (a non-CLOEXEC issuing file
  kept open - and a CLOEXEC one cancels the ticket at exec, exactly as
  documented); a dead requester's ticket does not survive its issuing
  file's last close; `PIDFD_THREAD` presenter descriptors are EINVAL.
* **Consent state machine**: eight concurrent redemptions of one approved
  ticket produce **exactly one grant**; the answer/withdraw race commits at
  most one transition each and the ticket ends in a legal state; a wrong
  token burns the approval (ticket Withdrawn, retry is NotApproved); a
  redemption at or past the deadline is `ETIMEDOUT` and the ticket expires;
  a REDEEM holder with a stolen token plus the requester's pidfd can redeem
  (the documented executor trust - REDEEM is the boundary, not the token);
  a redemption whose whole argument is unreadable spends nothing; one
  waiting ticket per user (a shown ticket still waits), four waiting
  globally, eight in the table, three issues per user per sliding minute,
  eight rate accounts - all measured from fresh uids; malformed requests
  refused with the documented errno for every field; unknown ioctls
  ENOTTY.
* **Audit**: the 100-burst-then-10/s admission limit with exact GAP
  accounting (dropped counts stated, worker states them within ~1 s);
  ordered, hole-free reads while the ring churns; ring wrap driven by
  minted principals (and RT-1 above); **an independent recomputation of
  every visible record's hash verifies** before and after the flood, and
  the visible chain ends at the status head; EMIT/READ edge cases (len 241,
  reserved fields, wild pointers, counts clamped to 64, sequences far past
  the head); concurrent emit+read hammering (3 s, six threads) with no
  unexpected error; after every right is dropped, status/read/emit are
  EPERM and the refusal is itself recorded; raw writes to `/dev/way` are
  refused and recorded.
* **Engine**: on the store kernel the legacy user-buffer load is sealed
  (EPERM, and QUERY/RUN/UNLOAD on an empty file are ENODATA); on the
  engine kernel (test-only loader, our own dev fragment) the hostile-model
  sweep ran: **every single-bit mutation of a valid model file** (checksum
  repaired, so the mutants are internally consistent hostile files) and
  **every truncation** - each refused for cause or accepted as a legal
  variant (shift-field and weight bits), with no splat; run-ioctl
  boundaries (rows 0/1/256/257, flags); `PROT_NONE` input and read-only
  output pages; run/load/unload churn from nine threads on one file for
  2 s; a signal during a multi-millisecond run; the access matrix before
  and after dropping `MODEL_USE`.
* **Decision core**: hostile requests (schema 0/5, version 2, count 0/33,
  empty mask, mask bits beyond count, rule index not approved, flags,
  deadline past the 5 s horizon) all EINVAL; every `i32` extreme in every
  row answers without a splat and never returns a choice outside the table;
  past deadlines fall back to the rule (audit backpressure gives EAGAIN
  with a rule fallback, documented); queue exhaustion returns EBUSY and the
  queue works again after; BIND without MODEL_ADMIN is EPERM and audited;
  unbind/foreign-fd paths refuse.
* **Store**: create 0 and >256 MiB refused; KV write/read while pinned;
  unpinned I/O EBUSY; pin after unpin keeps the pages (or reports a real
  purge); KV mapping refused EOPNOTSUPP; GET/REGISTER of junk refused;
  seal is idempotent and a sealed empty keyring registers nothing; every
  operation EPERM after the rights drop; a create whose audit record
  cannot be written **fails closed** (EAGAIN observed, retried after a
  mint, then succeeded).
* **The fixed-seed fuzzer** (xorshift64\*, seed `0x5245445445414d30`): 4000
  rounds per device per thread over every Way device ioctl, from root and
  uid 65534/1700, single- and multi-threaded - bit flips over valid
  templates, reserved-field dirt, wild and kernel pointers, crafted
  direction/size bits. Both batteries' fuzzers survived (the first
  battery's runs: ~4.89 M rounds each); the kernel log stayed clean of
  splats on the normal and engine kernels.

## The debug kernel

`kernel/configs/way-debug.config` carries `CONFIG_PROVE_LOCKING` with
`DEBUG_SPINLOCK`/`DEBUG_MUTEXES`/`DEBUG_RWSEMS`, `CONFIG_DEBUG_ATOMIC_SLEEP`,
`DEBUG_OBJECTS`, UBSAN (bounds, shift, div-zero, alignment, bool, enum),
`DEBUG_LIST/PLIST/SG/NOTIFIERS`, `FORTIFY_SOURCE`, `SCHED_STACK_END_CHECK`.

**What could not be carried, and why** (each refused by the build's own
fragment check, so the debug evidence is what it is):

* **KASAN**: `CONFIG_RUST` depends on `!KASAN || CC_IS_CLANG`
  (`linux/init/Kconfig`) and the tool root has no clang; with KASAN=y the
  merge silently drops the Rust governance core (`WAY_CONSENT`,
  `WAY_ENGINE`, `WAY_DECIDE`). A KASAN run needs a clang tool root first.
* **`UBSAN_INTEGER_WRAP`** (the wrap checking the integer engines most
  want): `depends on BROKEN` in this base.
* **`UBSAN_UNREACHABLE`** (objtool conflict), **`UBSAN_LOCAL_BOUNDS`**,
  **`DEBUG_CREDENTIALS`**, **`REFCOUNT_FULL`**: not selectable in this base.

**Runs**: `run-rt.sh debug` (both batteries, ~3.5 min of attacks) and the
existing suites `way-lsm normal`, `way-audit notpm`, `way-consent normal`
on the same kernel. **Every suite passed.**

**Every warning the debug kernel printed** is of one kind:
`UBSAN: misaligned-access` in *upstream* code - `mm/percpu.c`, `kernel/exit.c`,
`kernel/smp.c`, `arch/x86/unwind_orc.c`, `mm/slub.c`, `mm/maccess.c`,
`kernel/sched/fair.c`, `kernel/module/main.c`, `net/core/rtnetlink.c`,
`drivers/acpi/*` and similar (the classic this-cpu/percpu and packed-struct
patterns under GCC's alignment checker). Counts: **~245 reports during the
attack run, ~111 during each suite run. Zero reports in `security/way/` or
`drivers/way/`.** No lockdep splat ("possible deadlock", lock-order
inversion), no `DEBUG_ATOMIC_SLEEP` ("sleeping function called from invalid
context"), no oops, no `WARNING:` outside the UBSAN traces, on any debug
run.

## Reproduction

The commands below reproduce the original review on kernel `main` at
`74626cdfd`. To validate the fixes, use `WL_KERNEL_SRC=$PWD/.worktrees/way-rtfix`
and the fixed-branch test binaries, then require zero open findings from the
combined battery.

```sh
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export TMPDIR=$PWD/local/tmp/way-redteam-rt WL_KERNEL_SRC=$PWD/linux

# the unit kernel (store in, engine and decide as modules)
WL_KERNEL_OUT=$PWD/local/build/kernel-way-redteam \
WL_KERNEL_FRAGMENTS="$PWD/kernel/configs/way-lsm.config \
  $PWD/kernel/configs/way-consent.config $PWD/kernel/configs/way-store.config \
  $PWD/kernel/configs/way-sak.config $PWD/tests/way-redteam/kernel.config" \
WL_JOBS=8 sh tools/build-kernel.sh dev

# both batteries in one guest
sh tests/way-redteam/run-rt.sh normal
# the first battery alone, and the existing suites on this kernel
sh tests/way-redteam/run.sh normal
sh tests/way-redteam/run.sh suites

# the engine kernel: test-only legacy loader open, hostile-model sweep
WL_KERNEL_OUT=$PWD/local/build/kernel-way-redteam-engine \
WL_KERNEL_FRAGMENTS="$PWD/kernel/configs/way-lsm.config \
  $PWD/kernel/configs/way-consent.config $PWD/kernel/configs/way-engine.config" \
WL_JOBS=8 sh tools/build-kernel.sh dev
sh tests/way-redteam/run-rt.sh engine

# the debug kernel (insert way-debug.config before the unit fragment)
WL_KERNEL_OUT=$PWD/local/build/kernel-way-redteam-debug \
WL_KERNEL_FRAGMENTS="$PWD/kernel/configs/way-lsm.config \
  $PWD/kernel/configs/way-consent.config $PWD/kernel/configs/way-store.config \
  $PWD/kernel/configs/way-sak.config $PWD/kernel/configs/way-debug.config \
  $PWD/tests/way-redteam/kernel.config" WL_JOBS=8 sh tools/build-kernel.sh dev
sh tests/way-redteam/run-rt.sh debug     # the strict log check fails it: see the warnings above
WL_KERNEL_OUT=$PWD/local/build/kernel-way-redteam-debug sh tests/way-lsm/run.sh normal
WL_KERNEL_OUT=$PWD/local/build/kernel-way-redteam-debug sh tests/way-audit/run.sh notpm
WL_KERNEL_OUT=$PWD/local/build/kernel-way-redteam-debug sh tests/way-consent/run.sh normal
```

Judging: `WAY-RT ok` / `WAY-REDTEAM ok|HELD` - refused or behaved as
promised; `WAY-RT-OPEN <id>` / `WAY-REDTEAM FINDING <sev>:<name>` - open
findings (the run still passes; on the debug kernel the strict log check
fails the run so the warnings are noticed). Only `WAY-RT FAILED` /
`WAY-REDTEAM FAILED` / a kernel splat fails a normal run.

## Notes from the original review

1. Fix RT-1 (charge MINT records) first: it is one line of policy and it
   is the only finding that degrades a guarantee's *evidence* rather than
   its enforcement.
2. RT-3 wants a `security_perf_event_open` hook in `security/way/`; the
   same hook answers the `delete_module`/capability theme of RT-4 in one
   place ("an agent is refused, capability or not").
3. RT-2's kernel-side hardening (device modes shipped with the kernel,
   per-ticket presenter nomination) removes the image's single point of
   failure; until then the udev rule and the launchers' right-drops carry
   the two-user guarantee alone.
4. The KASAN limitation is a toolchain gap, not a design choice: adding a
   clang tool root to `tools/fetch-toolroot.sh` unlocks the missing half
   of the debug evidence (and `UBSAN_INTEGER_WRAP` needs an upstream move).
5. Two batteries live in this unit. The first battery's zombie-victim
   flaw (fixed in the rt battery's probes by minting the victim first and
   checking liveness before judging) is worth fixing in `redteam.c` so the
   suite's own findings list can be trusted by the next reader.
