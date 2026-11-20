# way-redteam2: the second red-team pass

A fresh, independent red-team pass over the governance core on kernel `main`
after the wave-9 and wave-10 fixes (`b9c500eb0`). The first pass is
`tests/way-redteam/` (`docs/review/redteam.md`); this battery starts from what
the fixes changed - the new refusal hooks, the per-user agent audit pool, the
uniform `ENOENT`, the device capability boundary - because new code is where
new bugs live.

The report is `docs/review/redteam2.md`.

Since wave 13 a process that is not root cannot present, answer or redeem. Where a
group needs a legitimate presenter it uses a root-effective process whose REAL uid is
the user's and whose rights are PRESENT, plus ISSUE or AUDIT_WRITE where the fixture also
issues tickets or writes audit records (`guest/rt2_handoff.c`: the B presenter keeps PRESENT and
AUDIT_WRITE as the fixture's audit writer; the nominee that issues its own ticket keeps ISSUE and
PRESENT, and AUDIT_WRITE when asked): that passes the kernel's presenter check through its
same-uid branch. The product's own nominee is root in both uids and
passes through the cross-user branch; that branch is exercised where the real nominee
runs, in `tests/way-redteam5` (its real-nominee controls), not here. The same holds
for the presenters of `tests/way-redteam` and `tests/way-redteam4`. One fixture, the
combined battery's `scenario_become` (`tests/way-redteam/guest/rt_consent.c`), holds
the rights of three product roles in one process; no verdict depends on that, and new
scenarios must not copy it.

## Groups (`./rt2 [all | group...]`)

| Group | Attacks |
|---|---|
| `pool` | one unprivileged uid mints ~250 live agents whose refused events keep pending counts in the audit account table (RT2-3, now a regression test): what the uid puts on the chain in an 8 s window, GAP records included, must stay within the 22 a second `way-audit.md` gives one user's agents, a GAP must name the uid's pool, and every dropped event must be stated after the flood; also the table under pressure, what an innocent second user pays, and an independent re-check of the visible chain's hashes |
| `oracle` | foreign live versus missing tickets through every ioctl that names one (READ, SHOW, ANSWER, POLL, WITHDRAW, REDEEM self and with a pidfd), from a same-uid session stranger, an other-uid stranger, an agent that requested PRESENT/REDEEM, and a root-effective other-uid nominee with PRESENT only; each pair has its exact errno and two matching REFUSE_DEVICE records |
| `wedge` | the single global shown-card slot (RT2-2, now a regression test): an ordinary uid's SHOW is refused EPERM and audited; root-effective fixtures then issue 6 s tickets inside the user's 3/min budget and show the next when the last ends, while another user's card must go up when the first ticket ends; with 120 s tickets and an accomplice, each card is taken down after its 15 s turn and never inside it, the cards go up in the order their presenters first asked, and the displacement records are read back from the chain. Built against a kernel tree from before the turn fix it prints the open finding instead |
| `handoff` | a displacement of which the chain takes the first record and refuses the second (`way-consent.md`, "One card, shared by turns"): three users; the first in line empties its own audit account when the turn of the card that is up is over and asks once a millisecond, so its `SHOW` writes `CONSENT_DISPLACED` and is refused `CONSENT_SHOWN` (`EAGAIN`). Judged: the card that was up is Issued again and takes no answer (`ESTALE`); no card is up while the clearing presenter holds back, and the second in line is refused `EBUSY` every time it asks; the clearing presenter's next `SHOW` puts its card up; the chain holds the one `DISPLACED` record, then that presenter's own `GAP`, then its `SHOWN` record of the later call. If the shape is not produced (both records written) the group says so and fails |
| `routes` | the wave-10 refusal hooks from unusual call paths: io_uring workers (IOSQE_ASYNC openat of tracefs and netlink audit sendmsg), open_by_handle_at into tracefs, overlay mounts over tracefs, debugfs and a bpf filesystem (RT2-1, now a regression test: the agent's open and listing are refused EPERM, plain root reads and lists; the capability-free user-namespace overlay of the instance variant fails the run if the agent gets through), a batched netlink audit message, syslog actions, and the documented leftovers (held-open descriptors, inotify, single-file fanotify marks, KEXEC_FILE_UNLOAD) re-measured |
| `regress` | short re-checks of the wave-9/10 fixes on main: the shared agent pool, the `/dev/way` capability boundary and self-only peer query, module unload and kexec refusals for an agent with every capability |

## Run

```sh
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export TMPDIR=$PWD/local/tmp/way-redteam2
sh tests/way-redteam2/run.sh normal    # redteam variant, built by tools/kernel-out.sh
sh tests/way-redteam2/run.sh debug     # adds kernel/configs/way-debug.config
WL_RT2_GROUPS="wedge handoff" sh tests/way-redteam2/run.sh normal   # only these, in this order
sh tests/way-redteam2/host-test.sh     # the runner itself, on the host: no guest, no kernel
```

`WL_RT2_GROUPS` takes names separated by spaces or commas. A name that is no group, a name
given twice, or `all` beside a name fails: in `run.sh` before anything is built, and in the
guest program, which checks every name before it runs any group.

## Judging

Every line names its case after its kind, `WAY-RT2 ok [<case>] ...`: the group while it runs,
and a probe's own name where the probe can say it did not run (`routes/io_uring-open`,
`routes/io_uring-audit`, `routes/inotify`, `routes/fanotify`, `routes/kexec-unload`,
`routes/overlay`, `routes/userns-overlay`, `routes/handle`, `regress/kexec`).

* `WAY-RT2 ok` - the kernel answered as the interface promises.
* `WAY-RT2-OPEN <id>` - a confirmed weakness, kept open for the report. The
  run still passes; the finding is the product.
* `WAY-RT2 note` - a diagnostic (a checkpoint, a count on the way): no verdict.
* `WAY-RT2-NOTRUN` - a probe that did not get as far as its question, for a reason the
  kernel itself gives: it was built without the thing (said by the errno or the file that
  says so: `ENOSYS`, mount's `ENODEV`, no `/proc/self/ns/user`, a type missing from
  `/proc/filesystems`), or a request was submitted and never completed. **It fails the run**
  unless `cases.toml` lists the case as not applicable on the run's profile with that text,
  or as out of the battery's claims (below). A setup step of root's that fails for any other
  reason is `WAY-RT2-FAILED`.
* One expected answer for each probe of an agent. Where the answer depends on the kernel
  tree, the tree says which: `KEXEC_FILE_UNLOAD` by an agent is refused `EPERM` by a tree
  that has the `kernel_kexec_unload` hook and answered 0 by one that has not. The battery
  tells them apart at build time by `WAY_AUDIT_WATCH_GROUP` in the tree's `way.h` (the
  constant and the hook came in one change), so it has to be built against the tree the
  guest's kernel is built from: `WL_KERNEL_SRC`, which `run.sh` passes to `build.sh` and
  which defaults to `linux/`. A run on a kernel with the hook then fails on 0 as an open
  finding would, and a battery built against the wrong tree fails on the other answer and
  says why.
* The `io_uring` probes run each request in a supervised child that reports through a pipe:
  "completed with result R" is judged (`EPERM` for an agent, after plain root's same
  request went through). The child says "submitted" as soon as the kernel has taken the
  request, before it waits: "submitted, no completion in 6 s" is `NOTRUN`, a child that
  said nothing in that time stalled before submitting and is `FAILED`, and a failed
  `io_uring_enter`, a child that died or any other broken step is `FAILED`. The probes used
  to end as "no completion": after reading the completion the old ring called
  `io_uring_enter` once more asking for another one, which never came.
* The pools are counted. In `pool`, each of the 248 agents counts the refusals it is given
  in its own slot; the window is judged only when all 248 minted and each was refused
  inside it, the controller collects every agent by its status, and the control and
  recovery probes need an issue that succeeded. In `regress`, the twelve agents start
  together, each accounts for its hundred calls, and what was admitted has a lower bound
  (the hundred a pool takes at once) as well as the upper one.
* `WAY-RT2-FAILED` (also from a child process: `tools/run-vm.sh` and `judge.sh` both look
  for the line, not only for an exit status), a kernel splat, or a run that did not finish
  what it was asked for fails the run. `judge.sh` requires each group's own line
  `WAY-RT2 group <name> done rc=0` and, as the last line of the battery,
  `WAY-RT2 done <the groups asked for> failed=0`.

## The one rule: a case that did not run is not a pass

Since the way-notrun unit `judge.sh` ends with the rule of all five red-team batteries,
`tools/redteam-verdict.py`, with this battery's tracked list `cases.toml`, on the profile of the
run: `normal` (redteam variant), `debug` (redteam-debug) or `instance`
(`WL_RT2_VARIANT=instance`, which builds user namespaces), and only for the groups asked for.
Every case the list requires ends in a verdict (HELD, OPEN, FAILED); in NOT APPLICABLE where an
entry names the case, the profile and the text of its NOTRUN, and the kernel option the variant
lacks; or in NOT RUN, which fails the run with a line naming the case, as does a required case
that printed nothing. The result line gives the counts apart and the commits:

    WAY-VERDICT way-redteam2/normal PASS cases=14 held=13 open=0 failed=0 not_applicable=1(routes/userns-overlay) not_run=0 not_covered=1(routes/handle) partly_not_applicable=0 partly_not_covered=0 outer=<commit> kernel=<commit> image=-

Not applicable:

| Case | Profile | Why |
|---|---|---|
| `routes/userns-overlay` | `normal`, `debug` | `CONFIG_USER_NS` is not set in the redteam variants; the `instance` profile runs the probe |
| `routes/fanotify`, `routes/kexec-unload`, `regress/kexec` | `instance` | `CONFIG_FANOTIFY` and `CONFIG_KEXEC_FILE` are set for the redteam variants only; the `normal` profile judges them |

**NOT COVERED** (out of the battery's claims, never counted):

| Case | Why |
|---|---|
| `routes/handle` | tracefs exports no file handles in any kernel (`name_to_handle_at` answers `EOPNOTSUPP` there), so there is no handle into tracefs for an agent to open by |

The unprivileged overlay probe (`routes/userns-overlay`) used to stop at its own control on the
instance variant: tracefs keeps its root directory to its owner (mode 0700) and its README to
root's group (0440), so the user could not read the README through its overlay or directly,
and its agent's refusal said nothing. Root now opens the directory to others and makes the
user's group tracefs's (`mode=0755,gid=<the user's>`, tracefs mount options) for the probe,
and puts both back after.

Timing: an `io_uring` request the kernel took and did not complete in 6 s is made again in a new
child, up to three tries; a third silence is NOT RUN and fails the run.

`host-test.sh` tests the runner without a guest: the real dispatcher linked with stand-ins
for the groups, `judge.sh` on prepared logs, among them the checks of the one rule (an unlisted
NOTRUN, a missing case, not applicable on another profile or with another text, an untagged
NOTRUN, a stale not-covered entry, three refused lists; `RT2_JUDGE=<judge>` puts them through
another judge), and `run.sh` end to end with a stand-in for qemu.

The `handoff` group first ran in a guest on 2026-11-17 (kernel main 94344112b), in a full
run (zero open findings) and in `WL_RT2_GROUPS="wedge handoff"`: the clearing presenter's
`SHOW` failed `EAGAIN` after 94 refused calls, the card that was up came down 15.15 s after
it went up, the second in line was refused while the slot was free, and the chain held the
`DISPLACED` record, that presenter's `GAP` of one, and its `SHOWN` record a second later.

Severity ranking and reproductions live in `docs/review/redteam2.md`.
