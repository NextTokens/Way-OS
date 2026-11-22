# Scheduling policy: scx_way

W4's scheduling scorer is implemented and **stays in shadow**. On the recorded
workload, active mode does not beat the kernel's default scheduler: median
wake-up lateness rises from 63.49 us to 1320.38 us and the 99th percentile from
2073.07 us to 2328.49 us. Throughput differences are small. Shadow itself is a
simple BPF fair scheduler, and also has worse latency than the kernel default.
Leave the kernel default running outside experiments. The host runner `tests/way-sched/run.sh`
launches a QEMU guest, where `tests/way-sched/test.sh` starts `scx_way` during tests. On both
image bases the package lists (`image/packages/preview.list`, `image/packages/own.list` and
their counterparts under `image/packages/debian/`) select packages, while `image/build.sh` and
the chosen builder script stage and install the project's programs and services; these paths do
not name `scx_way`.

BPF loading and scheduler tests run inside QEMU guests. No kernel
patch is needed. The 2026-11-14 measurements ran on kernel commit
`ca281681149daf18c1c6fcb689535d629ba855c1` (Linux 7.3.4, including consent, now an ancestor of
`main`), built in the unit's own output directory. The product is under `kernel/bpf/sched/`;
test fault injection is under `tests/way-sched/`.

## Build and run

From the repository root:

```sh
mkdir -p local/tmp/way-sched
export TMPDIR=$PWD/local/tmp/way-sched
export XDG_RUNTIME_DIR=/run/user/$(id -u)
export DBUS_SESSION_BUS_ADDRESS=unix:path=$XDG_RUNTIME_DIR/bus
export WL_KERNEL_SRC=$PWD/linux
export WL_KERNEL_OUT=$(sh tools/kernel-variant.sh dev)   # built from main when absent
sh tools/build-bpf.sh
sh tests/way-sched/run.sh test
WL_SCHED_PASSES=5 WL_SCHED_SECONDS=4 sh tests/way-sched/run.sh measure
```

The development kernel already enables sched_ext, BPF, and BTF. Without a
`WL_KERNEL_OUT` override, the BPF and test scripts use the dev variant,
`local/build/kernel-dev`, built by `tools/kernel-variant.sh` when absent.
`WL_BPF_OUT` defaults to `local/build/bpf-way-sched`. The build script:

- Builds the kernel tree's bootstrap bpftool and libbpf, using distribution
  tools already unpacked in `local/toolroot`. No new packages were needed.
- Explicitly supplies the selected build's `vmlinux` to the in-tree sched_ext
  Makefile. Generates `build/include/vmlinux.h` from that file, including when
  switching to an older build, via `VMLINUX_BTF="$KOUT/vmlinux"` rather than host kernel BTF.
- Uses the in-tree Makefile and headers for `scx_simple`, then compiles
  `scx_way`. Both loaders are static ELF binaries in `build/bin/`; their BPF
  programs are embedded in their generated skeletons.
- Uses a user scope capped at 8 GiB and eight CPUs by default. The fallback
  bounds address space and make parallelism. The kernel build uses the
  project's separate build-slot and resource limits.

Setting `WL_BPF_TEST=1` adds `build/test-bin/scx_broken` to the build. It has its own source,
BPF object, skeleton, and loader; no fault injection exists in `scx_way` or in
the normal kernel image. The test payload adds this binary and a static Rust
workload without external crates. The guest has four vCPUs and 2 GiB; the host
scope allows 600% CPU time to avoid throttling four guest vCPUs. The runner's
default wall-time limit is 240 seconds (`WL_VM_SECONDS` overrides it).

`tests/way-sched/run.sh` packs `test.sh` and the binaries, then uses
`tools/run-vm.sh` with separate `way-sched-test` / `way-sched-measure` images.
The loaders `scx_way` and `scx_broken` check for the harness's
`way.sched_guest=1` kernel-command-line token before opening a BPF object. This
is an operational guard, not a security boundary. The example loader `scx_simple`
has no such guard. Run the unmodified `scx_simple` example inside the guest.

Inside that guest, the interface is:

```text
/way/scx_way                      shadow, trained weights
/way/scx_way -a                   explicit experimental active mode
/way/scx_way -w /tmp/weights       shadow, four custom weights
/way/scx_way -a -w /tmp/weights    active, custom weights
```

A weight file contains exactly four whitespace-separated signed 16-bit decimal
integers, at most 254 bytes including whitespace, with no other content. The
loader writes array map `way_cfg`, key 0, before attaching, then freezes it
against further user-space writes. There is no pinned map or hot-update
protocol: stop and restart to replace the weights. SIGTERM/SIGINT destroy the
struct_ops link and restore the kernel fair class. Runtime kernel errors cause
a nonzero loader exit; there is no automatic restart after an ejection.

## Classification and scheduling

Task names set with `prctl(PR_SET_NAME, ...)` are hints:

| Class index | Prefix of task `comm` | Meaning |
|---:|---|---|
| 0 | `ws-ai` | CPU inference work |
| 1 | `ws-ui` | Interactive work |
| 2 | anything else | Batch, including unlabelled tasks |

Classification is sampled when a task becomes runnable and retained until it
becomes quiescent. Renaming an already runnable task takes effect on its next
runnable episode. Labels are per thread; set the worker thread's name. A task can
choose its own label, so this is not a trusted identity, entitlement, principal,
or cgroup isolation mechanism.

Shadow and active use one shared virtual-time priority queue and 2 ms slices.
The virtual-time mechanism is adapted from in-tree
`tools/sched_ext/scx_simple.bpf.c` at the kernel commit above. Runtime is charged
inversely to the task's normal weight. An idling task can accumulate at most one
slice of virtual-time credit. Actual elapsed execution is charged, so a yield
does not count as consuming a whole slice. An individual runtime observation
is capped at one second before weight scaling.

Shadow never uses the winner to change scheduling. Active divides the winner's
virtual-time charge by two, giving that class at most a 2x effective weight
multiplier relative to the task's normal weight. It does not lower another
class's weight, change scheduling class, or lengthen the 2 ms slice. This is a bounded
priority adjustment, not a hard latency or bandwidth guarantee. RT/deadline
classes retain their kernel semantics. Full sched_ext switching is used for the
normal, batch, idle, and ext policies.

## Stall watchdog and rescue

Two kernel mechanisms, both in `kernel/sched/ext/` of the tested kernel,
bear on how long a task may wait under this scheduler:

- The **stall watchdog** (`timeout_ms`, `check_rq_for_timeouts` in `ext.c`):
  once a runnable task has waited longer than the timeout, the kernel ejects
  the scheduler (exit kind 1026) and the fair class takes over. The check runs
  as delayed work with interval `watchdog_timeout / 2` (at least 1 jiffy), and
  the tick catches a watchdog work that fails to check in. Times quoted for it
  are nominal: delayed work has no wall-time deadline, and a paused guest
  reports longer waits. The kernel default and maximum timeout is 30 s.
- **Rescue** (`sub.c`) runs sub-scheduler tasks that lack the caps for their
  CPU, at a bandwidth configured on the root scheduler (`rescue_bandwidth_ppt`,
  `rescue_quantum_us`). A waiter parked on a CPU's rescue queue past the
  overload threshold, 16 funding periods (quantum divided by bandwidth,
  clamped to 1 to 15 s; 4096 ms with the defaults, 2% and 5 ms), makes the
  rescue timer look for the sub that used the most rescue time and eject it.
  That ejection is conditional: the timer runs as paced work without a hard
  deadline, no sub is judged within one threshold of the last ejection on that
  CPU, and the search can find no eligible victim.

While rescue is on, the kernel warns when loading a scheduler whose
watchdog is not longer than the threshold (`scx_rescue_check_timeout`), since
such a scheduler can be stall-killed over its parked waiters first:

```text
sched_ext: way: watchdog timeout 1000ms <= rescue overload threshold 4096ms
```

Before 2026-11-18 (wave 13), both `scx_way` and `scx_broken` asked for 1000 ms
with rescue at its defaults, so a `run.sh test` boot printed it seven times
(five `way` loads, two `way_broken`).

Neither scheduler uses rescue. Their ops have no `sub_attach`, so the
kernel refuses sub-schedulers under them (`-EOPNOTSUPP`, `sub.c`), and with no
subs a local insert returns the CPU's local queue rather than its rescue queue
(`scx_resolve_local_dsq`). Both therefore set `rescue_bandwidth_ppt =
SCX_RESCUE_DISABLE` and keep a 1000 ms watchdog: the kernel's check then stands
down, and a lost runnable task ejects the scheduler after a nominal 1 to 1.5 s.

| Scheduler | `timeout_ms` | Rescue |
|---|---:|---|
| `scx_way` | 1,000 | off (`SCX_RESCUE_DISABLE`) |
| `scx_broken` (test) | 1,000 | off (`SCX_RESCUE_DISABLE`) |

**If `scx_way` ever gains `sub_attach`**, rescue has to be configured and the
watchdog raised above the overload threshold first. The loader refuses ops
that set `sub_attach` with rescue off; with rescue on, the kernel's warning
and this suite's log check below catch a watchdog not above the threshold.

`test.sh` prints the kernel's own measure of the stall test's wait as
`WAY-STALL caught=<s>`, as diagnostic evidence; the gate is exit kind 1026 and the
ejection. The in-tree `scx_simple` keeps the 30 s default and rescue at its
defaults, and does not warn.

After `tools/run-vm.sh` passes a run, which authenticates the kernel log the
guest handed over, `run.sh` judges that log with `tests/way-sched/check-log.sh`:
a `sched_ext:` record of warning priority fails the run (`WAY-SCHED FAILED:
<n> sched_ext warning(s)`). The script is sound in that order (after `run-vm.sh`
authenticates the log). The expected ejection reports of `scx_broken` are of
error priority and are not matched; the backtrace the kernel prints after those
ejections (`scx_log_sched_disable`, `stack_trace_print`) has no level of its
own, so it is recorded at the default level, 4, but its lines do not start with
`sched_ext:`. A judge checking warning-priority records needs to treat that
backtrace (eight or nine lines on this kernel) after an expected ejection as
part of it.

## Scorer and observations

Origin: WayOS commit `a581659e`,
`kernel/core/scheduler.c:ai_sched_governor_run` and
`kernel/ai/sched_trained_weights.h`. The integer dot product and trained weights
are the same ones described in [way-engine.md](way-engine.md); the engine device
is not called from scheduler context. The old weights were fitted to a synthetic
hand-written oracle. This unit does not claim that they were trained on Linux
workloads.

The first enqueue after at least 100 ms since the previous decision computes
one score per class. Idle time does not cause timer wake-ups. Features are a
Linux mapping of the old inputs:

| Feature | Value |
|---|---|
| Recent consumption | Sum of the class's completed running intervals since the last decision, in whole milliseconds, clamped to 1,000,000 |
| Pending inference | Number of runnable **including running** inference-labelled tasks, clamped to 1,000,000; zero for other classes |
| Urgency rank | `3 - class_index`: 3, 2, 1 |
| Entitlement | Nominal 100 ms period cap shifted right by 6: `100 >> 6 = 1`, the same for the three classes |

```text
score = -28 * consumption + 208 * pending + 836 * rank - 284 * entitlement
winner = first class with the largest score
```

Weights are Q8.8, accumulated as a signed 64-bit integer without rescaling.
The bounds above make overflow impossible. Ties choose the first class, even
if the class is empty. The cap is a feature, not an enforced CPU quota; because
it is the same for the three classes, that weight does not affect their ranking here.
Runnable tasks are a stand-in for an application's actual request queue.
These differences from the old six-class governor are intentional and are
limits on transferring its learned weights.

A BPF spinlock serializes counts, the three-row decision, and its snapshot.
There are no allocations in the scorer. Per-task BPF storage is allocated by
`init_task`; failure refuses initialization. `observation` is an array map, key
0, holding the lock and `struct way_observation` from `way.h`: decision count,
last features and scores, winner, decisions per class, runnable counts,
runtime, enqueues, and applied boosts. The loader reads it with `BPF_F_LOCK`,
prints `WAY-SCHED` and three `WAY-SCORE` lines once a second, and prints a final
snapshot after detaching. Counters accumulate across events; printed rows are sampled
decisions, not an exhaustive decision trace. This is a local experimental map
layout, not a stable kernel ABI.

## Recorded workload and result

Recorded on 2026-11-14 in the guest described above, with the kernel's normal
1000 Hz tick and lazy preemption. No scheduler tuning or CPU-frequency setting
was changed. The five measured workers are pinned to guest CPU 0 to create
reproducible contention; the control thread is pinned to CPU 1:

- One interactive thread wakes to an absolute deadline at 5 ms intervals and does
  1,000 integer recurrence steps. Lateness is measured with CLOCK_MONOTONIC.
- Two batch threads run fixed 16,384-step xorshift units continuously.
- Two inference threads run fixed 64-by-64 integer matrix-vector units
  continuously, with fixed inputs and bounded outputs. These are a CPU-heavy
  stand-in, not a language-model benchmark.

Threads synchronize before a common start. CPU work warms up for half a second.
Complete units entirely within the common four-second window count toward
throughput. Every interactive deadline is recorded, including missed deadlines
and catch-up wakes. `workload.rs` is the exact workload specification.

Default, shadow, and active run five times in rotating order. The
table gives medians of the five per-pass statistics, not pooled percentiles.
A four-second pass has 800 wake-ups; throughput is aggregate units/second across the two
workers of that type. The gate requires no regression across the four
aggregate metrics and at least a 5% improvement in one; a positive synthetic
result would still need representative workloads before promotion.

| Mode | Passes | Median lateness (us) | p99 lateness (us) | Batch units/s | Inference units/s |
|---|---:|---:|---:|---:|---:|
| Kernel default | 5 | 63.49 | 2073.07 | 22472.00 | 377995.25 |
| scx_way shadow baseline | 5 | 1551.27 | 2560.45 | 22661.00 | 376967.75 |
| scx_way active | 5 | 1320.38 | 2328.49 | 22684.25 | 382860.00 |

Per-pass p99 lateness, microseconds:

| Mode | Pass 1 | Pass 2 | Pass 3 | Pass 4 | Pass 5 |
|---|---:|---:|---:|---:|---:|
| Default | 2071.48 | 2095.03 | 2073.07 | 2060.74 | 2113.34 |
| Shadow | 2191.73 | 2560.45 | 2819.83 | 2654.49 | 2382.73 |
| Active | 2232.61 | 2442.77 | 2328.49 | 2338.56 | 2181.07 |

**Verdict: the active scorer fails the benefit gate and stays shadow.** Default
wins latency. Active reduces the shadow baseline's median and p99, but is still
about 20.8x worse than default at the median and 12.3% worse at p99. Its batch
and inference throughput medians improve by about 0.9% and 1.3%. Those small
throughput differences are not evidence of a win on this shared development
machine. Some individual throughput passes were visibly disturbed; rotating
order and taking five-pass medians does not eliminate host interference.

The in-tree `scx_simple` smoke run also switched cleanly under load; its default
longer slice produced about 10.17 ms median and 20.16 ms p99 lateness in the
measurement run. It is not the 2 ms shadow baseline in the table.

[The measurement record](../../tests/way-sched/results/20261114-measure.log)
contains the 12,200 wake-up samples, per-pass counts, and 70 sampled three-row scorer
decisions. Recompute dot products, first-max choices, percentiles, throughputs,
and the gate with:

```sh
python3 tests/way-sched/summarize.py tests/way-sched/results/20261114-measure.log
```

This verifies 12,200 wake-up samples, including the 200-sample scx_simple smoke
run. The results do not establish multicore scalability, NUMA/cache behavior,
cgroup fairness, real inference latency, or performance on representative
applications or dedicated hardware. A shared global queue and spinlock will
limit scalability. Elapsed runtime also includes guest descheduling, so host
interference can affect accounting as well as the measurements.

## Guest checks and integration

`run.sh test` checks the unmodified example's switch and clean detach; the three
classes; shadow with no applied boosts; active with boosts; rank, reversed
rank, and tied weights; invalid weight files; and both containment cases. The
shell's pre-existing task is checked through `/proc/<pid>/sched`:
`ext.enabled=1` while attached and `0` after detachment or ejection. Sysfs
independently checks the scheduler name and enabled/disabled transitions.

The broken variant behaves normally for two seconds, then either dispatches to
an uncreated DSQ or stops dispatching runnable tasks. The kernel ejects it with
exit kind 1024 (runtime error) or 1026 (watchdog stall), respectively. Its timeout
is 1,000 ms with rescue off (see the watchdog section above). No test signal stops that loader: it loops on `UEI_EXITED` until the kernel
reports the ejection. Work already running survives; a fresh workload then
completes on the default scheduler. The kernel log is checked for warnings,
oopses, and panics. Expected sched_ext error dumps are retained inside the guest
and their exit kinds are recorded.

The functional record is
[20261114-test.log](../../tests/way-sched/results/20261114-test.log), checked with
the same `summarize.py`. On 2026-11-14, both functional and measurement runs reported
`run-vm: PASS`, and the following existing suites also reported PASS on that
kernel source and build, with no kernel changes:

```sh
sh tests/way-lsm/run.sh normal       # 19 tests, 0 failed
sh tests/way-audit/run.sh notpm      # 16 tests, 0 failed; unanchored verifier
sh tests/way-consent/run.sh normal   # 8 tests, 0 failed
```

Their `WAY-` result lines are retained in
[20261114-regressions.log](../../tests/way-sched/results/20261114-regressions.log).
No tracked existing file was changed for this unit. No tool-root additions,
external source downloads, host BPF loads, or kernel patches were needed.

Next consumers should keep active mode experimental, use the documented label
semantics as scheduling hints, and replace the workload proxy and collect
representative evidence before changing the default. Telemetry scoring is a
separate W4 unit; this interface covers scheduling.
