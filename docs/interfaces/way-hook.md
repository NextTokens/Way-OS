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
mask contains every captured candidate, and `rule_choice` is the actual victim's
index. The result is **shadow only**: no model result can change the signal,
victim, permission, or OOM return value. The decision core audits every
successful call on the normal Way chain. The tracepoint `way_hook:way_hook_oom` reports
the snapshot, model and rule indices, final choice, audit sequence and error;
it is for privileged diagnosis and the external guest test.

OOM may run in direct reclaim and inside RCU. It must not sleep for inference.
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
selected victim if it was not among them. If all slots are busy or the victim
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
and never waits. If the engine module is absent, the dependent hook module
cannot load, so the ordinary OOM path runs alone. The guest test attempts and
rejects that load before triggering an OOM. The separate
`oom_kill_allocating_task` shortcut also runs without a shadow call because it
does not run `select_bad_process()`. Module removal unregisters
the callback under `oom_lock` and drains every work item before unloading.

## Reproduce

From the outer repository root, with the host untouched:

```sh
export TMPDIR="$PWD/local/tmp/way-hook"
export XDG_RUNTIME_DIR=/run/user/$(id -u)
export DBUS_SESSION_BUS_ADDRESS=unix:path=$XDG_RUNTIME_DIR/bus
export WL_KERNEL_SRC="$PWD/.worktrees/way-hook"
export WL_KERNEL_OUT="$PWD/local/build/kernel-way-hook"
export WL_KERNEL_FRAGMENTS="$PWD/kernel/configs/way-hook.config"
export WL_JOBS=8
mkdir -p "$TMPDIR"
sh tools/build-kernel.sh dev
sh tests/way-hook/run.sh test
sh tests/way-hook/run.sh measure
```

The functional guest creates a memory cgroup, puts two processes with
different RSS and OOM adjustments in it, and triggers actual OOM kills with
the engine absent, no model bound, three trained-model decisions, a slow model unbound
while its decision runs, the model unbound again and the audit limit full. Its action lines report
which process died. The host verifier checks the tracepoint's selected PID,
rule and final indices; recomputes the bound model's answer from the captured
rows with the old scorer's integer weights; and checks each fallback. The
guest reads the audit chain and checks the exact count, schema, shadow authority and rule
choice on every admitted decision. It proves the in-flight unbind by checking
that the decision names the old binding and is recorded after the unbind
record. Audit saturation is induced through the normal `/dev/way` emit request
in the test guest.

The measurement warms both states, then runs ten paired passes in alternating
order with the module unloaded (site off) and loaded with the OOM model bound
(site on), eight memory-cgroup OOMs per half-pass. It reports the operation's
median and 99th-percentile latency, OOM
operations per second, and a separate thread's 1 ms wake-up lateness. These
are measurements in a shared-host KVM guest, not worst-case latency bounds.
Each on pass enables the tracepoint, clears the trace buffer, and counts
completed shadow calls; the summarizer rejects an on pass with zero calls.

## Result on the unit branch

The functional guest showed seven shadow calls and seven rule-equal actions,
plus one action after the hook load failed without the engine. Across three
trained-model OOMs, the host integer reference chose row 0 while Linux chose
row 1; the final answer and the killed PID remained row 1. Exactly six
admitted decisions had one audit record each. The
audit-full case returned `-EAGAIN`, left `audit_seq=0`, and did not delay or
change the OOM action. The slow-model call retained its binding after an
in-flight unbind, with the decision record sequenced after that unbind.

In the reviewed ten paired measurement passes (after warm-up), each on pass
completed exactly one shadow call, ten calls across 80 on-state OOMs. The
medians of each pass's median OOM latency were 4.671 ms off and 4.673 ms on;
OOM throughput was 59.14 and 56.55 operations/s. The wake-up median was 59.81
and 60.00 us. The per-pass 99th-percentile OOM latency medians were 4.949 and
4.988 ms; wake-up 99th-percentile medians were 75.49 and 75.88 us. Two on
passes had OOM tail spikes of 95.16 and 52.72 ms, while the largest off tail
was 6.37 ms. These spikes could be a hook cost or shared-host noise. Earlier
shared-host runs had wake-up tails in both directions. The possible tail cost
keeps the hook experimental, off by default, and in shadow authority.
