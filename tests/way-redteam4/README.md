# Fourth governance coverage battery

**Status at the tip (2026-11-18).** Every verdict of this battery is HELD on the kernel that
`kernel/series/` builds: on the wave 13 integration tip `544c73e84`, which kernel `main`
contains, `sh tests/way-redteam4/run.sh all` printed 28 verdict lines, all HELD, with no
OPEN, FAILED or NOTRUN and every guest's kernel log judged clean (last section below). The
findings this battery reproduced on the earlier kernel `a28e212b8` were fixed by these kernel
changes (`kernel/series/`, by subject):

- the audit reach of one user's agents (`audit-shared-debt`, `audit-cross-user`): "way: keep
  agents' audit counts in their pool, not in accounts of their own" and "way: warn if the
  shared account ever holds an agent's audit count", with "way: KUnit cases for the audit
  table under one user's agents";
- fanotify groups received after mint (the transfer cases): "way: judge who reads and
  answers a fanotify group, not only who made it", "way: an agent takes no mark away from a
  fanotify group made privileged" and "fanotify: use no-file sentinels for a reduced reader".

Every OPEN result described below was measured on kernel `a28e212b8`.

Tests only; run inside the project's small QEMU guests. `sh tests/way-redteam4/run.sh all`
(or one case below) boots the `coverage` variant of `kernel/variants.conf` (the dev base
plus `tests/way-redteam4/kernel.config`), asked through `tools/kernel-out.sh` as every
suite asks for its own: `tools/kernel-variant.sh` builds it into an output of its own
when it is absent, from `WL_KERNEL_SRC` (default `linux/`). A private build in
`WL_KERNEL_OUT` is used as it is: `sh tests/way-redteam4/build.sh` makes one (four jobs
under `nice -n 10`). Follow the project rules for runtime exports, detached jobs, disk
checks, and serial guest execution. The runner exports the runtime variables and checks
disk space before each boot. All artifacts go under this checkout's `local/`; each
invocation retains a separate run directory and serial log.

| Case | Evidence required |
|---|---|
| `decide-replace`, `decide-unload`, `decide-unload-bound` | Real model control, traced engine entry, two observed kernel waiters, mutation strictly inside all three calls, old binding and answer retained, subsequent admissions and recovery; UNLOAD alone keeps the binding and new admissions on the old model |
| `decide-fifo` | 32 consecutive rounds with four heavy threads sharing one principal and three light principals; queue waits establish admission order, function tracing checks actual inference entry order; only MODEL replies count as served; 12 additional rounds concurrently release heavy/light callers, overflow the four-call quota, and retry behind observed light waiters |
| `consent-full` | Four withdrawn retained and four waiting tickets remain readable through three reverse-polled presenter turns, each asserted as 15..18 seconds using ioctl time bounds; immutable requests, late ANSWER ESTALE/no token; table ENOSPC even after one waiting ticket withdrawn; close recovery |
| `consent-edges` | Queue place expires while another presenter maintains its place, withdrawal frees the shown slot, short queued ticket is live before and expired after its deadline |
| `consent-deadlines` | Successful ANSWER with nonzero token; Shown deadline with two refreshed waiters; five concurrent withdrawal/expiry races at fixed -2/0/+2/-1/+1 ms offsets, both final outcomes required, each consistent with its own ioctl/deadline bounds |
| `peer` | Non-root same-principal child succeeds, distinct same-uid principal EACCES with unchanged output; unminted same-uid and minted different-uid callers also query self and reject the foreign agent; decoded pidfs process control succeeds, decoded nonleader thread fails EINVAL alive and exited |
| `routes` | Root kexec unload succeeds; root fanotify mount event and blocked/allowed permission event; agent EPERM correlated to its own gate records; SCM_RIGHTS transfer after mint of root-made file/mount/permission groups to agents (non-root ones without capabilities, denied direct file access): the agent's event has PID 0 and no file, with its WATCH_READ record, and plain root reading the same group gets PID and readable file; for a permission group the agent's read and its FAN_ALLOW (a second case: FAN_DENY) fail EPERM with both records, the open still waits, and root's read and FAN_ALLOW release it; matching WATCH_GROUP record for agent-made group |
| `actor` | Non-root non-agent reads a root-mounted tracefs overlay, then its agent is refused; record correlates principal, PID/TID, real uid/euid against that agent and the different mounter uid |
| `audit` | One ordinary uid mints 320 agents before measurement; one-agent named-loss control; four many-agent rounds reconcile successful EMIT and refused EAGAIN with USER/GAP records; a sustained ten-second post-burst window includes anonymous debt and the same uid's checked mint refusals |
| `audit-cross` | Identical work by four other UIDs before/during 320-agent pressure; eight principals each below its own burst; correlate own records, counts, consent ISSUE and decide CALL, report per-UID latency and anonymous loss |

`HELD` needs all the stated controls and assertions. `OPEN` is a reproduced
contract discrepancy with severity, not a security pass. `FAILED` means a fixture
broke. `NOTRUN` is limited to observed failure to overlap/sample queue waits or
overlap continuous flooding, or scheduling outside the stated withdrawal-race window, after
the retries below; **since the way-notrun unit it fails the run** (it used to be allowed for
eight named cases, among them `audit-shared-debt`, which never prints it). The outside judge
requires each guest verdict exactly once and the shared runner's complete kernel-log verdict,
then applies the rule of all five red-team batteries (`tools/redteam-verdict.py`) with the
tracked list `cases.toml`: every case of the run's profile (the `run.sh` case) ends in a
verdict; a NOTRUN, or a case that printed nothing, is NOT RUN and fails the run with a line
naming the case. No case of this battery is not applicable and none is out of its claims.
Its result line, and the one `run.sh all` ends with over every run's log:

    WAY-VERDICT way-redteam4/decide-fifo PASS cases=2 held=2 open=0 failed=0 not_applicable=0 not_run=0 not_covered=0 partly_not_applicable=0 partly_not_covered=0 outer=<commit> kernel=<commit> image=-
    WAY-VERDICT way-redteam4 PASS profiles=12 cases=28 held=28 open=0 failed=0 not_applicable=0 not_run=0 not_covered=0 partly_not_applicable=0 partly_not_covered=0 outer=<commit> kernel=<commit> image=-

A run enters the total only once its own judge passed (a failed run's cases are NOT RUN in
the total). Each case prints one verdict line: two fail the run.

The timing cases retry inside the case, three tries each; the last try that misses prints
NOTRUN (earlier misses print a `WAY-RT4-DATA retry` line): `decide-replace`,
`decide-unload`, `decide-unload-bound` (the whole lifecycle again from the heavy model),
`decide-fifo` and `decide-quota-contention` (all rounds again), `audit-cross-user` (the attack
measure again after the accounts refill, 12 s), `consent-withdraw-expiry-race` (the five races
again by the same five users, one ticket each a try, inside the three a minute each is
given). A retry may only replace a try that neither met its timing nor saw the contract
broken: a try that saw an invariant fail is the verdict, OPEN, whatever its timing
(`retry.h`; `judge-test.py` compiles it and refuses the old rule, which retried on the timing
alone). The guest is given 300 s for that (its program 280 s). No earlier battery or product source is modified.

Limits: these are finite scheduling samples; no claim of general memory safety,
real-time response, universal fairness, or every rolling audit-rate window. The
shared-debt case attributes its interval by excluding other writers and reconciling
its own calls, never by assigning an anonymous GAP to a named agent. It checks
observed shared-GAP spacing, not an unexposed worker round number. The audit run is
unanchored (no TPM). Root cooperation is required for the fanotify transfer. On kernel
`a28e212b8`, receipt **after** mint exposed two findings (PID/file disclosure and
access-decision authority through permission groups), and the interface then described only
descriptors held before mint; both are fixed (status above). Non-root recipients have no effective capabilities and cannot open
the watched root-only file directly. All models are synthetic copies of input[0], so
answers are independent of large-magnitude arithmetic. Function tracing observes the engine's C `mutex_trylock` call from Rust
`run_loaded`, and `schedule_timeout` from the decision queue: Rust entries
themselves are not traceable on this build. No test code is added to the kernel
image. `PYTHONDONTWRITEBYTECODE=1 python3 tests/way-redteam4/judge-test.py` checks
the outside judge against missing, duplicated, failed and OPEN verdicts, and the one rule
(every case's NOTRUN fails, a missing case fails, not applicable only on its profile, five
refused lists); `--judge <judge.py>` puts the same logs through another judge.

Second-round review supersedes the earlier “16 HELD, no OPEN” statement. The
original `consent-full-turns` did not test queue enforcement or turn duration;
`audit-shared-debt` understated a single ordinary UID's reach; and
`fanotify-root-transfer` mislabeled post-mint authority transfer. On `a28e212b8` the audit
reach and the two fanotify findings were OPEN (suggested S3) when reproduced. `audit-cross-user`
reads as a suggested S2 if another UID's records become anonymous or its audited work gets EAGAIN despite
remaining below its own burst. Counts are reconciled across the whole isolated
interval; the test does not pretend an anonymous record identifies its source.

Every new run folder preserves its unit source snapshot and SHA-256 manifests of all unit sources, selected
kernel UAPI, guest launcher/init/judges, kernel image/configuration and payload,
plus outer and kernel commits. The runner accepts OPEN as a completed measurement;
it does not convert it to a safety pass. Exact second-round serial logs and results
are recorded in the local report after guest verification.

Verified second-round run on kernel `a28e212b8`: 27 verdict lines, **21 HELD,
6 OPEN**, no FAILED/NOTRUN; LSM normal, audit notpm and consent normal passed.
The 15-second turns measured 15085/15045/15036 ms. The deadline races produced
three Withdrawn and two Expired outcomes. Concurrent contention produced 12 BUSY
quota replies, 12 successful retries and 96 MODEL replies; light-call maximum was
456 ms. UNLOAD alone served the next call with the old bound model.

On that kernel, `audit-shared-debt` was OPEN (S3): four anonymous GAPs counted 2304 events
from one ordinary UID. The separate rate window held at 420 records in ten seconds.
`audit-cross-user` was OPEN (suggested S2): with 319 producers spanning the victim
interval, four other UIDs lost attribution for 209 events; calls returned EAGAIN
for 101 emits, three consent ISSUEs and five decisions. Their baseline had no
loss or EAGAIN, and each principal stayed below its own 100-event burst. All loss
counts reconcile. This demonstrated denial and blurred accounting, not increased
latency (each principal's measured batch remained below one millisecond).
The four transfer reproductions (`fanotify-root-transfer`,
`fanotify-nonroot-transfer`, `fanotify-mount-transfer`,
`fanotify-permission-transfer`) covered **two findings, OPEN on that kernel**, both S3:
PID/file disclosure after mint, and access-decision authority through a permission
group. All four disclosed the opener PID and readable root-only file; the
permission reproduction also released a blocked open. Root cooperation was required.

On kernel `a28e212b8`, `audit-shared-debt`, `audit-cross-user` and all four transfer
lines printed OPEN; the six OPEN lines were reproductions, not six distinct findings.
Kernel unit `way-audittable` then took up the two audit probes' expectation lines and kernel
unit `way-fanread` the four transfer expectation lines, with the fixes named in the status
above.
From the checkout root, rerun the current regressions with `sh tests/way-redteam4/run.sh audit`,
`sh tests/way-redteam4/run.sh audit-cross`, or `sh tests/way-redteam4/run.sh routes`,
following the build/job instructions above. No product code was changed.

The fanotify transfer findings were taken up in the kernel (unit way-fanread: who
reads and who answers a group is judged at the read and the answer,
`docs/interfaces/way-lsm.md`). The reader now reports what it met and the parent
judges, so a case needs the agent's own audit records and the root control; a fifth
case, `fanotify-permission-deny-transfer`, answers FAN_DENY. On kernel `a28e212b8`
the five cases were OPEN (the agent's FAN_DENY refused root's open: `open_errno=1`);
on a kernel with the `fanotify_group_use` hook all eight `routes` verdicts are HELD.

On the wave 13 kernel batch (the audit table under one user's agents, the fanotify reader
and answer judgment with the ring and perf rules, hook work on `system_dfl_wq`; integration
tip `544c73e84`), `sh tests/way-redteam4/run.sh all` printed **28 verdict lines, all HELD**,
no OPEN, FAILED or NOTRUN, every guest's kernel log judged clean. `audit-shared-debt`: four
rounds of 2,536 to 2,538 refusals each, every one stated under the uid's own names, no shared
record. `audit-cross-user`: during the flood each of the four other uids' eight principals
kept 50 of 50 records, with no loss, no anonymous GAP and no `EAGAIN` from emit, consent
ISSUE or decide. The six fanotify transfer lines and `fanotify-gates` are HELD as described
above. No case's expectation changed for the batch; `build.sh` and `run.sh` are as before.
