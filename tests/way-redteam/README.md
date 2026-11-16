# way-redteam: the red-team attack suite

The project's red-team pass over the governance core. The `way-rtfix` unit
turns the targeted open findings into regressions. The report is
`docs/review/redteam.md`.

Two batteries share this directory. They were written in parallel against
the same brief and both run in the guest; neither deletes the other.

| Battery | Build | Program | Notes |
|---|---|---|---|
| first | `build.sh` | `redteam` | `guest/redteam.c`: principals, enforcement, cross-principal consent (single use, burn, wrong requester, answer/withdraw/redeem races, expiry, pidfd games, fork identity, foreign presenter, limits), audit, its own device fuzz, SAK, peer, kmsg |
| rt | `build-rt.sh` | `rt` | `guest/rt_*.c`: trace-adjacent calls (perf_event_open, pidfd_getfd, /proc/pid/mem, process_vm_writev), module autoload via AF_ALG, module unloading and the capability-gated routes (kernel memory, tracefs, debugfs, the kernel log, Linux audit, fanotify marks, kexec) by an agent that kept root capabilities, TRACEME both ways, user namespaces, pid recycling vs pidfd identity, peer disclosure; consent identity games (exec, mint-after-issue, presenter fd shapes PIDFD_THREAD/PIDFD_SELF_*, concurrent redemption, deadline redemption, EFAULT output, stolen token); audit flood/wrap/gap plus an independent recompute of the visible chain; engine hostile-model sweep (every bit flip of a valid model, every truncation) and run/churn/interrupt edges; decide hostile requests, queue exhaustion, bind checks; store lifecycle and seal-then-junk; the fixed-seed fuzzer over every device from root and uid 65534 |

`run-rt.sh [normal|debug|engine]` packs both batteries into one guest and runs
them. `run.sh` remains the first battery's runner. Both accept private scratch
and guest-name overrides for a unit run.
The normal kernel is built once with the fragments `run.sh` names (plus the
unit fragment `kernel/config` here); the debug kernel adds
`kernel/configs/way-debug.config` (lockdep, DEBUG_ATOMIC_SLEEP, UBSAN and
friends; **no KASAN**, which on this GCC toolchain would silently drop
CONFIG_RUST and with it the whole governance core — see the fragment and
`docs/review/redteam.md`). Every warning it prints goes into the report.

The consent scenarios each run as their own uid: the kernel's issue rate
limit is three tickets per user per sliding minute, and the battery
issues more than a dozen. `way_engine_test.ko` is packed with the modules
when the build has it, so the engine parser attacks reach the real
inference paths instead of the store's unsigned-model refusal.
`run-rt.sh engine` exists for the hostile-model sweep, so it fails rather than
pass without it: the guest stops when `way_engine.ko` does not take its
test-only `allow_unverified=1`, and the outside judge requires the line
`WAY-RT ok [engine] engine attack group done` and no `[engine/sealed]` line. The battery
prints that line only when every hostile group's child exited cleanly; a child
that fails reports its group and withholds the line. `sh tests/way-redteam/engine-fail.sh`
makes one group fail on purpose (`WL_RT_ENGINE_FAIL`) and requires the sweep to fail.

## Judging

* `WAY-RT ok` / `WAY-REDTEAM ok|HELD` - refused or behaved as promised.
* `WAY-RT-OPEN <id>` / `WAY-REDTEAM FINDING <sev>:<name>` - confirmed
  weaknesses, kept open for the report. **The run still passes**; the
  findings are its product.
* `WAY-RT-FAILED` / `WAY-REDTEAM FAILED` - infrastructure or interface
  regression; fails the run.
* Any kernel splat in the log fails the run.

The fuzzer's seed is fixed (`0x5245445445414d30`, xorshift64*), so a run of
the same build makes the same calls in the same order.
