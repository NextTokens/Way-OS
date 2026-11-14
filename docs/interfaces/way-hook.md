# Shadow OOM decision hook

`CONFIG_WAY_HOOK=m` builds `way_hook_oom.ko` in `drivers/way/hook/`. It is
experimental and off by default. The module requires `way_engine.ko` and
`way_decide.ko`. The OOM callback registration is in `mm/oom_kill.c`; when the
option is off, the added call sites compile out.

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
not wait there. The worker runs in process context without spinlocks. It gives
the decision core a 50 ms monotonic deadline. The first 31 candidates that
still have a leader `mm` are kept; the last slot is reserved for the kernel's
selected victim if it was not among them. If all slots are busy or the victim
has already lost its leader `mm`, that OOM event has no shadow call. The kernel
action remains unchanged. The tracepoint is emitted only for calls that were
actually made.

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
cannot load, so the ordinary OOM path runs alone. Module removal unregisters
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
the engine absent, no model bound, a trained model bound, a slow model unbound
while its decision runs, the model unbound again and the audit limit full. Its action lines report
which process died. The host verifier checks the tracepoint's selected PID,
rule and final indices; recomputes the bound model's answer from the captured
rows with the old scorer's integer weights; and checks each fallback. The
guest reads the audit chain and checks schema, shadow authority and rule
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

## Result on the unit branch

The functional guest showed five shadow calls and five rule-equal actions, plus
one action with the engine absent. With the trained OOM model, the host integer
reference chose row 0 while Linux chose row 1; the final answer and the killed
PID remained row 1. Four admitted decisions had one audit record each. The
audit-full case returned `-EAGAIN`, left `audit_seq=0`, and did not delay or
change the OOM action. The slow-model call retained its binding after an
in-flight unbind, with the decision record sequenced after that unbind.

In the final ten paired measurement passes (after warm-up), the medians of
each pass's median OOM latency were 5.07 ms off and 5.34 ms on; OOM throughput
was 49.23 and 50.66 operations/s. The wake-up median was 62.58 and 62.00 us.
The 99th-percentile OOM latency was 6.53 and 6.57 ms; the wake-up 99th
percentile was 92.01 and 82.25 us. All off/on pass ranges overlapped. Other
shared-host ten-pass runs had wake-up tails in both directions, including one
with 1.26 ms off and 1.50 ms on. There is no consistent harm signal across
these guest runs, but a small tail cost is not excluded. The hook remains off
by default and in shadow authority.
