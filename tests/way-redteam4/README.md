# Fourth governance coverage battery

Tests only; run inside the project's small QEMU guests. Use the read-only kernel
source in `WL_KERNEL_SRC` and a private output in `WL_KERNEL_OUT`. Build the dev
base plus `tests/way-redteam4/kernel.config` with `sh tests/way-redteam4/build.sh`
(four jobs under `nice -n 10`),
then run `sh tests/way-redteam4/run.sh all` (or one case below). Follow the project
rules for runtime exports, detached jobs, disk checks, and serial guest execution.
The runner exports the runtime variables and checks disk space before each boot.
It never implicitly builds a kernel. All artifacts go under this checkout's
`local/`; each invocation retains a separate run directory and serial log.

| Case | Evidence required |
|---|---|
| `decide-replace`, `decide-unload` | Real model control, traced engine entry, two observed kernel waiters, mutation strictly inside all three calls, old binding and answer retained, subsequent admissions and recovery |
| `decide-fifo` | 32 consecutive rounds with four heavy threads sharing one principal and three light principals; queue waits establish admission order, function tracing checks actual inference entry order; only MODEL replies count as served |
| `consent-full` | Four withdrawn retained and four waiting tickets remain readable through three presenter turns; immutable requests, late ANSWER ESTALE/no token; table ENOSPC even after one waiting ticket withdrawn; close recovery |
| `consent-edges` | Queue place expires while another presenter maintains its place, withdrawal frees the shown slot, short queued ticket is live before and expired after its deadline |
| `peer` | Non-root same-principal child succeeds, distinct same-uid principal EACCES with unchanged output; decoded pidfs process control succeeds, decoded nonleader thread fails EINVAL alive and exited |
| `routes` | Root kexec unload succeeds; root fanotify mount event and blocked/allowed permission event; agent EPERM correlated to its own gate records; actual SCM_RIGHTS transfer of both root-made and agent-made groups |
| `actor` | Non-root non-agent reads a root-mounted tracefs overlay, then its agent is refused; record correlates principal, PID/TID, real uid/euid against that agent and the different mounter uid |
| `audit` | One ordinary uid mints 320 agents before measurement; one-agent named-loss control; four many-agent rounds reconcile successful EMIT and refused EAGAIN with USER/GAP records; a sustained ten-second post-burst window includes anonymous debt and the same uid's checked mint refusals |

`HELD` needs all the stated controls and assertions. `OPEN` is a reproduced
contract discrepancy with severity, not a security pass. `FAILED` means a fixture
broke. `NOTRUN` is limited to observed failure to overlap/sample queue waits or
failure to produce shared debt. The outside judge requires each guest verdict
exactly once and the shared runner's complete kernel-log verdict. No earlier
battery or product source is modified.

Limits: these are finite scheduling samples; no claim of general memory safety,
real-time response, universal fairness, or every rolling audit-rate window. The
shared-debt case attributes its interval by excluding other writers and reconciling
its own calls, never by assigning an anonymous GAP to a named agent. It checks
observed shared-GAP spacing, not an unexposed worker round number. The audit run is
unanchored (no TPM). The root fanotify transfer is the documented descriptor
boundary, not a bypass finding. All models are synthetic copies of input[0], so
answers are independent of large-magnitude arithmetic. Function tracing observes the engine's C `mutex_trylock` call from Rust
`run_loaded`, and `schedule_timeout` from the decision queue: Rust entries
themselves are not traceable on this build. No test code is added to the kernel
image. `PYTHONDONTWRITEBYTECODE=1 python3 tests/way-redteam4/judge-test.py` checks
the outside judge against missing, duplicated, failed and OPEN verdicts.

Verified on kernel `a28e212b8`: all 16 verdicts HELD, no OPEN or final NOTRUN;
224 mixed-load decisions served in FIFO order over 14.1 seconds. One uid caused
four anonymous GAPs counting 2,416 lost events in the discrete rounds; the
sustained window contained 411 records (including ten anonymous GAPs) in ten
seconds, below 430. The existing LSM normal, audit notpm and consent normal
suites also passed. Earlier setup failures and unsampled overlaps remain in
the run logs; they are not counted as coverage.
