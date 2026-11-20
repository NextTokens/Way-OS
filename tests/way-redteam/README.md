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

The first battery's consent scenarios ask as three ordinary users and root,
not as a user each: the kernel remembers eight users for the issue rate and
gives each three tickets in a sliding minute, and the battery is over in well
under one. Eleven tickets are issued before the limits scenario: three,
three and two by three users, one each by two more (the second and third
round of the withdraw race) and one by root; the limits scenario has a user
of its own. That is seven of the eight accounts. The comment at
`at_consent_core` in `guest/redteam.c` has the plan, and
`hosttests/way-consent/tests/battery.rs` replays it against the kernel's table
with the clock standing still, so no timing can make a fixture meet `EAGAIN`.
(Before, every scenario was a user: ten users for eight accounts. That it
failed only now and then was the other fault: three fixtures read from the
wrong pipe, so six scenarios never ran, printed `ok ... fixture`, and their
requesters were killed at varying points before or after asking.)
The runners pack `way_engine.ko`, `way_decide.ko` and `way_engine_test.ko` only when the
booted build made them (its `modules.order` names them, `pack-modules.sh`): a `.ko` left in
the output by an earlier configuration, or in the reused payload folder by another mode, was
built for another kernel, and the loader's refusal of it is a warning that fails the run. A
module not built is named in a `WAY-RT-MODULE not packed ...` line (no case: a module is not a
case). No case opens
`way_engine_test`'s device; what lets the engine parser attacks reach the real inference
paths instead of the store's unsigned-model refusal is `way_engine.ko`'s own
`allow_unverified`, which only `CONFIG_WAY_ENGINE_TEST` compiles in (the engine variant).
`run-rt.sh engine` exists for the hostile-model sweep, so it fails rather than
pass without it: the guest stops when `way_engine.ko` does not take its
test-only `allow_unverified=1`, and the outside judge requires the line
`WAY-RT ok [engine] engine attack group done`, no `[engine/sealed]` line, and the line of
a long run that was really interrupted (`[engine/interrupt] long run interrupted at a slice
point`). The battery prints the completion line only when every hostile group's child exited
cleanly; a child that fails reports its group and withholds the line.
`sh tests/way-redteam/engine-fail.sh` makes one group fail on purpose (`WL_RT_ENGINE_FAIL`)
and requires the sweep to fail.

The interrupt case loads the largest single layer the model format allows (65536 inputs to
200 outputs, 13 MiB), runs one row to learn what a row costs, then sends itself a signal
100 ms into a batch of 256 rows and requires `EINTR` at about that moment, a delivered
signal, and the same answer from the same file afterwards. It first unloads whatever an
earlier group left on the shared open file (that leftover answered its load `EBUSY`, which
the old case counted as "no finding" without running), and its handler is a real one: the
old case ignored the signal, and an ignored signal is never pending. On a kernel that seals
raw loads the six hostile groups print `WAY-RT-NOTRUN`, each by name.

## Judging

* `WAY-RT ok` / `WAY-REDTEAM ok|HELD` - refused or behaved as promised.
* `WAY-RT-OPEN <id>` / `WAY-REDTEAM FINDING <sev>:<name>` - confirmed
  weaknesses, kept open for the report. **The run still passes**; the
  findings are its product.
* `WAY-RT-FAILED` / `WAY-REDTEAM FAILED` - infrastructure or interface
  regression; fails the run. Also from a child process: `tools/run-vm.sh` looks for the
  line, and the helpers of `guest/rt_common.h` turn any child status but a clean exit into
  a failure of the group (they used to drop it, and a child that returned early without a
  line was a group that "finished").
  Where a fixture mints an agent it waits up to 20 s for the minter's audit account
  (`rt_mint_wait`): that is fixture recovery after the groups that emptied the account, so
  that the case behind the mint runs. It measures nothing about throttling and is no
  statement that a mint is admitted within 20 s; the audit groups judge the limit itself.
* `WAY-RT-NOTRUN` / `WAY-REDTEAM NOTRUN` - the case did not get as far as its question
  (a device this kernel does not build, a mode that seals what the case attacks, an
  inconclusive probe). Not a verdict and not `ok`. **It fails the run** unless `cases.toml`
  lists the case as not applicable on the run's profile with that text, or as out of the
  battery's claims (below, "The one rule").
* Any kernel splat in the log fails the run.
* A run that passed `run-vm.sh` is then judged by `judge.sh`, which requires what a run
  that did its work prints: each battery's last line with `failed=0`, a verdict (`HELD` or
  `FINDING`) of every consent scenario of the first battery, the completion line of every
  group of the rt battery, and in engine mode the sweep and the interrupted run; then the
  one rule below, whose result line is the run's result.

## The one rule: a case that did not run is not a pass

Since the way-notrun unit every run ends with the rule of all five red-team batteries,
`tools/redteam-verdict.py`, applied by `judge.sh` with this battery's tracked list
`cases.toml` on the profile of the run: `first` (`run.sh normal|debug`), `rt`
(`run-rt.sh normal|debug`) or `engine` (`run-rt.sh engine`). A case is the name a first-battery
line carries (`WAY-REDTEAM HELD <name>`, findings by the alias table of the list) or the tag of
an rt line (`WAY-RT ok [<tag>]`). Every case the list requires on the profile ends in exactly one
of:

* a verdict: HELD (`ok`/`HELD`), OPEN (`WAY-RT-OPEN`, `FINDING`) or FAILED;
* NOT APPLICABLE: the case said NOTRUN with the text an entry of `[[not_applicable]]` names, on a
  profile that entry names; the entry says which kernel option the variant lacks;
* NOT RUN: any other NOTRUN, and a required case that printed nothing. **NOT RUN fails the run**,
  with a line `WAY-VERDICT way-redteam/<profile> NOT RUN <case>: <why>`.

Cases out of the battery's claims (`[[not_covered]]`, the table below and
`docs/LIMITATIONS.md`) are counted apart and never as a verdict; one that gives a verdict fails
the run until the list is corrected. The result line gives the counts apart and the commits:

    WAY-VERDICT way-redteam/rt PASS cases=97 held=91 open=0 failed=0 not_applicable=6(engine/...) not_run=0 not_covered=5(...) partly_not_applicable=0 partly_not_covered=1(decide/hostile) outer=<commit> kernel=<commit> image=-

`cases` = held + open + failed + not applicable + not run. Not covered is apart: whole cases, and
the cases that kept a verdict on their other lines (`partly_not_covered`); so is
`partly_not_applicable` (a case that held on its other lines while a listed part did not apply,
such as the kexec and fanotify routes of `lsm/capped-agent-routes` on the engine profile). A
commit with changes not committed carries `-dirty`.

A timing case's retry may only replace an attempt that neither reached its question nor saw a
verdict or a failure (`guest/rt_retry.h`, checked by `host-test.sh`): what an attempt saw is
final, whatever its timing.

Not applicable (the variant lacks what the case needs; another profile runs it):

| Case | Profile | Why |
|---|---|---|
| `engine/hostile-files`, `run-edges`, `churn`, `interrupt`, `dropped-use`, `nobody` | `rt` | `CONFIG_WAY_ENGINE_TEST` is not set in the redteam variant: the store kernel seals raw model loads (`run-rt.sh engine` runs them) |
| `lsm/capped-agent-routes`: the `kexec_file_load` and fanotify routes | `engine` | `CONFIG_KEXEC_FILE`, `CONFIG_FANOTIFY` are set for the redteam variant only (`kernel.config`) |
| `sak_double_open`, `sak_unprivileged_open`, `sak_write` | `engine` | `CONFIG_WAY_SAK` is not set in the engine variant |

**NOT COVERED** (out of this battery's claims, never counted; the reason is the list's):

| Case | Why, and where it is judged instead |
|---|---|
| first battery `agent_binfmt_request_refused` | an exec of an unknown format fails `ENOEXEC` whether or not the agent's module request was refused: the case can never see the refusal. The module-request hook is judged by `tests/way-redteam3/run-binfmt.sh` and `run-alg.sh`, not this exec route |
| `lsm/agent-alg` | `CONFIG_CRYPTO_USER_API` is set in no variant this battery runs on; `tests/way-redteam3/run-alg.sh` judges the agent's AF_ALG module request |
| `lsm/agent-userns` | `CONFIG_USER_NS` is set in no variant this battery runs on; `tests/way-redteam3/run-userns-overlay.sh` runs the same case (`rt lsm-userns`) on the instance variant and requires its verdict |
| `consent/table` | one user's waiting limit stops one requester before the retained table of eight fills; `tests/way-redteam3/run-consent-table.sh` fills it with eight users |
| `decide/queue`, and the extreme-state calls of `decide/hostile` | no model is bound in this battery's guests; `tests/way-redteam3/run-decide-legacy.sh` runs both against a bound model |

Timing cases retry inside the case, within a stated bound; a case whose bound is exhausted is
NOT RUN and fails the run:

| Case | Bound |
|---|---|
| `audit_gap_stated` | three floods of 150 records |
| `audit_read_under_churn` | three churns of 0.5 s, each by a fresh user (1620, 1621, 1622) so its mints are its own |
| `audit/flood` | three floods of 400, two seconds apart, when the account was found empty |
| `audit/concurrent` | three hammers of three seconds, two seconds apart |
| `decide/hostile`, `decide/queue`, `decide/nobody` (audit backpressure) | 41 calls, 250 ms apart (ten seconds), each with its deadline as far from the call as the first |
| `consent/presenter-fd` (the card slot taken) | 41 tries, 500 ms apart (twenty seconds, past one card's fifteen-second turn) |
| `consent/limits` (the first issue `EAGAIN`) | 14 tries, five seconds apart (65 s, past the sliding minute) |
| `withdraw_redeem_race`, `consent/answer-withdraw-race` | their three rounds (one user and ticket each: the issue limits allow no more) |
| `answer_redeem_race`, `consent_single_use` | the attempts until the ticket is settled (above) |
| `agent_f_setown_sigio`, `lsm/fown-sigio` (the control signal) | one second for the signal aimed at the process itself |
| `audit/verify` | fifty chases of a moving head |
| `audit/wrap` | ninety rounds of a fresh user each |
| `lsm/pid-reuse` | 40000 forks |

## Cases that do not run, by mode (before the one rule)

The table below is the state before the rule (kept for the record); the lists above replace it.

After the second review every `ok` line was read against the question "can this print if the
operation never happened?". Where the answer was yes the line is now a failure (a fixture
that broke, a call that failed), a judged condition, or `NOTRUN`. `NOTRUN` is kept for a
result the battery observed: a kernel built without the thing, an inconclusive probe, calls
that did not overlap. `judge.sh` lists them at the end of a run. With the variants as they
are built today they are work still to do, not coverage:

| Case | `run.sh normal` | `run-rt.sh normal` | `run-rt.sh engine` |
|---|---|---|---|
| first battery `agent_binfmt_request_refused` (the agent's exec of an unknown format fails with another errno than `EPERM`) | not run | not run | not run |
| `lsm/agent-alg` (AF_ALG is not built) | - | not run | not run |
| `lsm/agent-userns` (user namespaces are not built) | - | not run | not run |
| `consent/table` (one user's waiting limit stops the push before the table of eight fills) | - | not run | not run |
| `decide/queue`, the extreme-state calls of `decide/hostile` (nothing binds a model) | - | not run | not run |
| `engine/hostile-files`, `run-edges`, `churn`, `interrupt`, `dropped-use`, `nobody` (the store kernel seals raw loads) | - | not run | run |
| `lsm/capped-agent-routes`: `kexec_file_load` and the fanotify routes (not built in the engine variant) | - | run | not run |
| first battery `sak_device` (not built in the engine variant) | run | run | not run |

`lsm/pid-reuse` was in this table until it was given a victim it can reap: the group's shared
victim is another process's child, its number stayed with its zombie, and numbers below 300
are never given out again. It now starts a victim above 400, reaps it, forks until the number
is in use again (about 29,700 forks with the guest's `pid_max` of 30000) and requires `ESRCH`
from the dead process's pidfd.

Fixtures. Every fork, pipe, open, read, write, wait, mapping, thread creation and ioctl that
a case needs before it can ask its question is checked, and its failure is a failure line
with the errno: in the first battery through `FORK()` and `FIX_EXIT()` (a child says where
it broke before it exits), in the rt battery through `rt_bad` and the child helpers of
`rt_common.h`. Short reads and writes count as failures; a loop that ends early says why
(the kernel-log scan is complete only when it ends with `EAGAIN`). Left unchecked on
purpose: cleanup (`kill` and `waitpid` of a process already judged, `WITHDRAW` and `UNLOAD`
after a case), the fuzzers' own calls, and the flood loops whose effect is judged from the
chain's counters.

Three shapes a pass must not have, checked across both batteries and the second suite:

* a count that includes calls refused at the door. Both fuzzers count a device as fuzzed
  only when some of its own commands got past `ENOTTY`, `EPERM` and `EACCES`, for root and
  for the unprivileged user alike (each device that opens has commands an ordinary user may
  make; the engine, which does not open for one, is reported as that refusal and not as
  fuzzed). The device's own commands are counted apart from the random ones (first battery)
  and from the rounds that craft the command word (rt battery): what those are answered
  proves nothing about the device. The store's table in the first battery held three
  commands of an object's descriptor, which the control device answers `ENOTTY`; they are
  out;
* a rise in one of the chain's own counters taken as this case's work. The gap, mint-flood
  and read-under-churn cases of the first battery and the gap case of the rt battery judge
  what their own flood counted (records refused, mints taken and refused) and, for the rt
  gap case, the gap records that name the flood's principal since the flood began. The
  read-under-churn case reads back to back for as long as the churn mints, and `HELD` needs
  a read that returned records and across which a mint was made: each minter adds to a
  shared count as its mint call returns, and the reader finds the count moved between its
  reading of it before the read and after. No such read is `NOTRUN`;
* a wait whose return is unused. Every `waitpid` is checked; a child that cannot be
  collected is a failure line.

Still read from the chain's totals, and said so in their lines: that the ring has wrapped
(a state of the ring, which the verification after it needs), that nothing dropped is left
unstated, and the 400-record upper bound of the mint flood (the whole chain's growth is
the most the flood can have added).

Cases that used to be skipped or could not fail, and now run or are judged: the store's two
unsigned-file checks (they opened `/etc/passwd`, which the guest does not have), the engine
churn (its loads were all `EBUSY`: nothing was ever unloaded or loaded), `consent/pid-reuse`
(the dying requester's file was not the last reference), `consent/mint-after-issue` (a fork
minted, not the requester), `consent/answer-withdraw-race` (the withdrawal came from another
process and was `ENOENT` every time), `consent/faulting-output` (the page was readable),
`consent/stolen-token` (both outcomes were `ok`), and the audit group's flood, gap, wrap and
hammer cases (every outcome was `ok`).

## What a consent verdict of the first battery needs

`HELD` is printed only when the operation it names was made and answered as documented:

* the races park their parties at a barrier in shared memory and release them with one
  store. The withdraw race (three rounds, a user and a ticket each) needs the requester's
  own `WITHDRAW` return, every executor's `REDEEM`, exactly one winner with the loser
  refused as documented, and one round whose calls overlapped in time; with none it says
  `NOTRUN`. The answer race has another process redeem with the ticket's number and a
  guess, once a millisecond and then back to back across root's `ANSWER`; `HELD` needs an
  attempt that returned before the `ANSWER` call began (`EACCES`), one in flight during it,
  one burn and no grant (else `NOTRUN`). The attempts go on until the ticket is settled.
  Before the answer nothing bounds them but the answering process (a count of eighty once
  ran out before the answer came); after an attempt has begun once the answer returned the
  ticket has five seconds to be settled. Where an attempt lay against the `ANSWER` call is
  told by the clock, read immediately before and after each `REDEEM` and immediately
  before and after the `ANSWER`, so only counts and three intervals are kept and no buffer
  can fill. An attempt counts as in flight only when it came back after the `ANSWER` call
  began, did not begin after it returned, and was refused `EACCES` with no burn before it.
  The last is the kernel's word on the order: once the answer has had its effect a wrong
  secret is burnt or refused `EAGAIN`, never `EACCES` again before the burn, so that
  `REDEEM` looked at the ticket before the answer's effect and cannot have begun after
  `ANSWER` returned, whatever happens between a process reading the clock and entering
  the kernel. The burning attempt itself is counted apart ("around") and proves no
  overlap; an attempt begun after the answer returned and still refused `EACCES` before
  the burn is a finding. The note line gives the intervals of the `ANSWER` call, of the
  first attempt in flight and of the burn, in nanoseconds from the `ANSWER` call's
  beginning. A burn
  that never comes is the finding `answer_redeem_race_no_burn` only when attempts that
  began after the answer returned, and were not refused `EAGAIN`, burnt nothing; all of
  them refused `EAGAIN` is `NOTRUN`, and none made is a failure of the fixture. The
  single-use case needs two redeemers at least, a call in flight with another, and a grant
  on record before the replay is judged;
* the pidfd games need all six probes made (not a pidfd, a dead process, a zombie, a
  second thread's descriptor, the leader thread's descriptor, then the live requester
  still redeems); a probe that could not be made is `NOTRUN` and there is no `HELD`. The
  errno of each probe is printed;
* a refusal is judged by its documented errno (`ETIMEDOUT` past the deadline, `EALREADY`
  for a replay, `EACCES` after a burn, `ENOENT` for a stranger), and against a ticket the
  scenario has read as live, before and after;
* a fixture that broke (a fork, a pipe, a pidfd open, a party that did not reach the
  barrier) is `FAILED`.

`judge.sh` then asks for each scenario's own verdict names; `host-test.sh` checks that it
knows every verdict the scenarios can print.

## First guest runs (2026-11-17, kernel main 94344112b)

Ten runs of `run.sh normal` in a row pass, each with every consent verdict and an
`ANSWER`/`REDEEM` overlap measured; `run-rt.sh normal` and `engine`, `engine-fail.sh` and
`tests/way-consent/run.sh normal` pass. Every run of the first battery, in each of the three
modes, has the same one finding; what did not run differs by mode and is in the table above:

* `FINDING S2:consent_pidfd_games`, mask 8: a `PIDFD_THREAD` descriptor of a thread that is
  not the group leader is answered `ESRCH` by `REDEEM`, where `way-consent.md` says
  thread-specific pidfds are `EINVAL` (the leader thread's descriptor is `EINVAL`). The
  kernel's `pidfd_get_task` finds no thread-group task for such a descriptor before
  `way_consent_peer` looks at the flag. Nothing is granted and the approval is not spent;
  the documented errno and the kernel disagree. The expectation is left as documented.

The battery's own fuzz used random command numbers, which no device has (a number carries
its direction and argument size): every round was `ENOTTY`. Every second round is now one of
the device's commands with random bytes.

## Host-side tests

`sh tests/way-redteam/host-test.sh` needs no guest and no kernel build: both batteries
compile without a warning; the long model is accepted by the engine's own validator and a
batch of it is long enough to interrupt (the kernel module's Rust files, compiled on the
host); `judge-test.sh` puts prepared serial logs through `tools/run-vm.sh` with a stand-in
for qemu; `judge.sh` is run on prepared logs, made whole from `cases.toml`, among them the
checks of the one rule (a required case missing, an unlisted NOTRUN, a not-applicable on a
profile or with a text its entry does not name, a not-covered case with a verdict, four
refused lists; `RT_JUDGE=<judge>` puts the same logs through another judge); and `run.sh` and
`run-rt.sh` run end to end on prepared logs. `sh hosttests/way-consent/run.sh` includes the ticket schedule (`battery.rs`).

The fuzzer's seed is fixed (`0x5245445445414d30`, xorshift64*), so a run of
the same build makes the same calls in the same order.
