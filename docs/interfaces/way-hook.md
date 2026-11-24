# Shadow OOM decision hook

`CONFIG_WAY_HOOK=m` builds `way_hook_oom.ko` in `drivers/way/hook/`. It is
experimental and off by default. The module requires `way_engine.ko` and
`way_decide.ko`. The OOM callback registration is in `mm/oom_kill.c`; when the
option is off, the added call sites compile out and the original
`oom_kill_process()` condition remains in the compiled branch.

## Decision and safety

The live decision is Linux's OOM victim selection. The rule is the victim that
`select_bad_process()` selected. After `oom_kill_process()` has acted, a work
item asks schema `WAY_DECIDE_OOM` about the captured candidates through
`way_decide_shadow()`. This entry point forces shadow policy for the call even
if the administrator bound the schema in ADVISE mode for device callers. The approved
mask sets the low `count` bits for the captured candidates, and `rule_choice` is the actual
victim's index. The result is **shadow only**: no model result can change the signal,
victim, permission, or OOM return value. The decision core audits every
successful call on the normal Way chain. The tracepoint `way_hook:way_hook_oom` reports
the snapshot, model and rule indices, final choice, audit sequence and error;
it is for privileged diagnosis and the external guest test.

OOM selection runs in direct reclaim and under RCU in `oom_evaluate_task()`, so the
callback does not sleep for inference.
The callback copies at most 32 rows into one of four preallocated slots under
`oom_lock`, then queues work after the kill path. It does no allocation and does
not wait there. At most one completed snapshot is queued every 250 ms, a
system-wide limit of four shadow calls per second. Skipped OOM events have no
shadow audit record and never change the victim. This leaves most of the
non-agent audit account's sustained 10-record-per-second allowance for other
writers, though those writers still share that account with the hook.
The worker runs in process context without spinlocks. It gives
the decision core a 50 ms monotonic deadline. The first 31 candidates that
still have a leader `mm` are kept; the last slot is reserved for the kernel's
selected victim if it was not among them. If the four slots are busy or the victim
has already lost its leader `mm`, that OOM event has no shadow call. The kernel
action remains unchanged. The tracepoint is emitted only for calls that were
actually made.

The worker decision path does not allocate: the service and model references
are cloned without allocation, the admission queue has fixed storage, engine
inference uses scratch buffers allocated when the model was loaded, and the
synchronous audit append uses its preallocated ring. It therefore does not
enter a `memalloc_noreclaim_save()` scope or consume reclaim reserves. Model
loading and binding can allocate, but neither happens in this worker.

Rows contain, in order: thread count, a class weight from `oom_score_adj`, RSS
pages, and VMA count. Linux has no Way priority classes; the weight maps
`oom_score_adj` from -1000..1000 to 1..50, where a larger number means less
protection. This is an approximation of the old scorer's class input. The
model therefore has no authority to act on a victim. The worker's own
principal and PID appear on the decision audit record; the tracepoint carries
the selected victim PID. The original OOM caller's identity is not carried
through the work item.

No model bound and an unbind during a run give the rule answer. An audit
admission failure gives an error, zero audit sequence and the rule answer; the
audit chain counts the dropped event in a GAP. The OOM action already happened
and never waits. In the test's modular configuration, inserting `way_hook_oom.ko` before its
dependencies (`way_engine.ko` and `way_decide.ko`) fails, so the ordinary OOM path runs alone
(with those dependencies built into the kernel, there is no separate dependency module to be
absent). The guest test attempts and rejects loading `way_hook_oom.ko` before loading those
modules, then triggers an OOM. The separate
`oom_kill_allocating_task` shortcut also runs without a shadow call because it
does not run `select_bad_process()`. Module removal unregisters
the callback under `oom_lock` and calls `flush_work()` on the four work slots before unloading.

The work item goes on `system_dfl_wq`, this kernel's unbound default queue
(not bound to a CPU, may sleep). `system_unbound_wq` is the same kind of
queue under its old name: 7.3 marks it deprecated and warns once a boot
about the first work item queued there. That warning is a kernel record of
priority 4, so it fails `test`, `measure`, and `trace` modes of the suite's runner by the general rule
of `tools/judge-log.sh` (no entry of `tools/kernel-log.allow` names it for
the hook suite), whichever code queued the work.

## Reproduce

From the outer repository root, with the host untouched:

```sh
export TMPDIR="$PWD/local/tmp/way-hook"
export XDG_RUNTIME_DIR=/run/user/$(id -u)
export DBUS_SESSION_BUS_ADDRESS=unix:path=$XDG_RUNTIME_DIR/bus
export WL_KERNEL_SRC="$PWD/linux"
mkdir -p "$TMPDIR"
export WL_KERNEL_OUT=$(sh tools/kernel-variant.sh hook)   # built from main when absent
sh tests/way-hook/run.sh test
sh tests/way-hook/run.sh measure
```

The functional guest creates a memory cgroup, puts two processes with
different RSS and OOM adjustments in it, and triggers actual OOM kills with
the engine absent, no model bound, three trained-model decisions that disagree
with Linux's rule, one that agrees, a slow model unbound while its decision
runs, the model unbound again and the audit limit full. Its action lines report
which process died. The host verifier checks the tracepoint's selected PID,
rule and final indices; recomputes the bound model's answer from the captured
rows with the old scorer's integer weights; and checks the fallback cases. The
guest reads the audit chain and checks the exact count, schema, shadow authority and rule
choice on every admitted decision. It proves the in-flight unbind by checking
that the decision names the old binding and is recorded after the unbind
record. Hook-loaded named phases unload and reload the hook after their trace arrives,
so a sample does not depend on a delay between phases. The burst check requires four OOMs to
finish inside 250 ms with one shadow trace. That elapsed time also
includes process spawning and teardown: heavy host load tends to make the
test fail, not pass, when the burst exceeds its window. Audit saturation is
induced through the normal `/dev/way` emit request in the test guest and kept
full until the worker's trace arrives.

The measurement warms three states, then rotates their order over ten passes by
default: module unloaded (off), loaded without a model (unbound), and loaded
with the OOM model bound (on). Set `WL_HOOK_PASSES` for a longer run. A state
runs eight memory-cgroup OOMs per pass. It reports the operation's
median and 99th-percentile latency, OOM
operations per second, and a separate thread's 1 ms wake-up lateness. These
are measurements in a shared-host KVM guest, not worst-case latency bounds.
Loaded passes enable the tracepoint, clear the trace buffer, and count
completed shadow calls; the summarizer rejects a loaded pass with zero calls.
The reported OOM operation begins when the second process starts filling its
mapping and ends when `waitpid()` sees a killed child. It includes memory
faults, the OOM path, victim exit and scheduling; it is not the duration of
`out_of_memory()` alone. `sh tests/way-hook/run.sh trace` adds guest
function-graph traces of `out_of_memory()`, `oom_kill_process()` and
`way_hook_oom_work()`, with `/proc/pressure/memory` samples. Tracing itself
slows the operation, so trace runs are diagnostic rather than a performance
comparison. It compiles in a configured build tree with the compiler that built it, so it
runs where the tree is: in the Debian builder guest, which runs
`tests/way-hook/compare-off.py --tree` after every build whose configuration has
`CONFIG_WAY_HOOK` (the `hook` variant) and gives its report back as `compare-off.txt`, in the
output's manifest. Run `WL_KERNEL_OUT=<the hook variant's guest output> python3
tests/way-hook/compare-off.py` to judge it: the output must pass the shared check
(`tools/kernel-guest-verify.sh --guest`, its boot kernel chain held to the allowlist:
`WL_KERNEL_REQUIRE_GUEST_BOOT=1` whatever the caller set), and the report must hold a PASS for each compared
function and the guest's exit status 0. (`--tree`, with `WL_KERNEL_SRC`, `WL_KERNEL_OUT` and
`TMPDIR`, compares in a build tree directly: a development build here is no evidence.) It takes
the fork's
`mm/oom_kill.o` compiler command, compiles both the fork's and `base-v7.3.4`'s
`oom_kill.c` against the **fork's** generated configuration and headers, and
injects `off.h` to undefine `CONFIG_WAY_HOOK` and `CONFIG_WAY_HOOK_MODULE`.
The fork-changed headers reached through `<linux/security.h>` by both sources
are `include/linux/security.h`, `include/linux/lsm_count.h`,
`include/linux/lsm_hook_defs.h`, and `include/uapi/linux/lsm.h` (which adds
`LSM_ID_WAY=200`); the fork `mm/oom_kill.c` also includes the new
`include/linux/way_hook.h`, which declares the hook callbacks. The comparison
therefore proves equivalence in the fork's header and configuration context,
not in a separate build of the unmodified base tree.

## Result on the unit branch

In the initial unit-branch check (before the 2026-11-14 revision that added `bound-agree` and
the burst test), the functional guest showed seven shadow calls and seven rule-equal actions,
plus one action after the hook load failed without the engine. Across three
trained-model OOMs, the host integer reference chose row 0 while Linux chose
row 1; the final answer and the killed PID remained row 1. Exactly six
admitted decisions had one audit record per decision. The
audit-full case returned `-EAGAIN`, left `audit_seq=0`, and did not delay or
change the OOM action. The slow-model call retained its binding after an
in-flight unbind, with the decision record sequenced after that unbind.

In the reviewed ten paired measurement passes (after warm-up), the ten on passes
completed one shadow call per pass, ten calls across 80 on-state OOMs. The
medians of the per-pass median OOM latency were 4.671 ms off and 4.673 ms on;
OOM throughput was 59.14 and 56.55 operations/s. The wake-up median was 59.81
and 60.00 us. The per-pass 99th-percentile OOM latency medians were 4.949 and
4.988 ms; wake-up 99th-percentile medians were 75.49 and 75.88 us. Two on
passes had OOM tail spikes of 95.16 and 52.72 ms, while the largest off tail
was 6.37 ms. These spikes could be a hook cost or shared-host noise. Earlier
shared-host runs had wake-up tails in both directions. The possible tail cost
keeps the hook experimental, off by default, and in shadow authority.

## Tail-cost follow-up, 2026-11-14

The revised functional guest passed with eight shadow calls and seven admitted
decision records. The model disagreed with the rule in three cases and agreed
in one; the final choice remained the rule's across the eight shadow calls. The audit-full call returned
`-EAGAIN` with no decision record. Four rapid OOMs completed in 119 ms in a
loaded guest and produced one shadow trace, so removing the 250 ms limiter
would fail the test.

The untraced runs below used the same kernel and eight OOMs per state per pass.
Values are medians of the pass statistic, in microseconds. The
per-pass "p99" is the largest of eight operations. The longer run occurred
under substantially higher shared-host load; load readings were recorded
alongside those runs.

| Run | Statistic | Off | Unbound | On |
|---|---|---:|---:|---:|
| 20 passes | OOM operation median | 5,032 | 5,079 | 5,254 |
| 20 passes | OOM operation p99 | 5,473 | 5,539 | 6,636 |
| 20 passes | Largest operation | 7,397 | 8,717 | 7,499 |
| 50 passes, high load | OOM operation median | 8,579 | 9,076 | 8,985 |
| 50 passes, high load | OOM operation p99 | 10,493 | 10,750 | 10,216 |
| 50 passes, high load | Largest operation | 18,495 | 14,631 | 16,453 |
| 20-pass repeat, high load | OOM operation median | 6,601 | 6,456 | 6,400 |
| 20-pass repeat, high load | OOM operation p99 | 7,488 | 7,656 | 7,382 |

The repeat under elevated load reversed the small bound-versus-off median
difference. This is consistent with load variation at the millisecond scale;
it does not establish a worst-case bound. In the 20-pass trace run, median
`out_of_memory()` durations were 35.8, 39.6 and 44.0 microseconds for off,
unbound and on. The callback may account for some of those few microseconds,
but tracing changes the timings.

With guest function-graph tracing over 20 further three-state passes, the
largest full operation took 31.55 ms off, 31.72 ms unbound, and 32.22 ms on.
The longest `out_of_memory()` calls in those same passes were 319, 400 and
649 microseconds respectively. Five additional traced passes under higher
host load found operation maxima of 36.12, 37.39 and 32.28 ms, while the
`way_hook_oom_work()` maxima were 48 microseconds unbound and 61 microseconds
on. `/proc/pressure/memory` recorded pressure in the three states; its
ten-second average stayed below its two-decimal-place display resolution.
The worker is far shorter than the operation tails, and the off state had
tails at least as large in the same runs. The original 95 and 53 ms events
did not recur, so their exact trigger remains unknown; the measurements
localize the observed long waits outside the OOM selection and hook worker.

The worker's call chain was checked for allocation. `way_decide_shadow()`
clones pre-existing `Arc` references, uses a fixed queue and stack scores,
then calls engine inference using scratch buffers allocated at model load.
The synchronous audit append writes the preallocated ring; its follow-up work
uses predeclared `irq_work` and delayed work. Binding and model loading can
allocate but do not run in the OOM worker. No reclaim-suppression scope is
needed on this path.

With `CONFIG_WAY_HOOK` disabled, `oom_evaluate_task()` had 594 instruction
bytes and 12 relocations, and `out_of_memory()` had 1,330 instruction bytes
and 49 relocations. Both instruction sequences were byte-identical to
`base-v7.3.4` in the comparison context above. `out_of_memory.cold` in
`.text.unlikely` also matched: 120 instruction bytes and 12 relocations.
`oom_evaluate_task()` had no split cold body. The main `out_of_memory()` body
had three different string-table offsets, but those relocations resolved to the
same string in both objects. The compared compiled-off functions were unchanged.

**Verdict:** the observed millisecond tail latency is in the broader
victim-exit/wait operation and occurs with the hook off as well. No hook-code
cause for those large tails was found. Small on-state costs remain: the first
20-pass operation p99 was 6,636 us on against 5,473 us off (+21.3%), and the
traced `out_of_memory()` median was 44.0 us on against 35.8 us off (+8.2 us).
Tracing perturbs those kernel timings, and the later high-load operation repeat
reversed the on/off difference; neither result establishes zero cost.
The 95 ms event remains unaccounted for, so the hook remains experimental,
off by default and in shadow authority.
