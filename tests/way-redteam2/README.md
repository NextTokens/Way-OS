# way-redteam2: the second red-team pass

A fresh, independent red-team pass over the governance core on kernel `main`
after the wave-9 and wave-10 fixes (`b9c500eb0`). The first pass is
`tests/way-redteam/` (`docs/review/redteam.md`); this battery starts from what
the fixes changed - the new refusal hooks, the per-user agent audit pool, the
uniform `ENOENT`, the device capability boundary - because new code is where
new bugs live.

The report is `docs/review/redteam2.md`.

## Groups (`./rt2 [all | group...]`)

| Group | Attacks |
|---|---|
| `pool` | one unprivileged uid mints ~250 live agents whose refused events keep pending counts in the audit account table (RT2-3, now a regression test): what the uid puts on the chain in an 8 s window, GAP records included, must stay within the 22 a second `way-audit.md` gives one user's agents, a GAP must name the uid's pool, and every dropped event must be stated after the flood; also the table under pressure, what an innocent second user pays, and an independent re-check of the visible chain's hashes |
| `oracle` | foreign live versus missing tickets through every ioctl that names one (READ, SHOW, ANSWER, POLL, WITHDRAW, REDEEM self and with a pidfd), from a same-uid session stranger, an other-uid stranger and an agent that kept PRESENT/REDEEM; the two REFUSE_DEVICE records must be indistinguishable except for time and sequence |
| `wedge` | the single global shown-card slot (RT2-2, now a regression test): one unprivileged principal issues 6 s tickets inside its 3/min budget and shows the next the moment the last ends, and another user's card must still go up when the first ticket ends; with 120 s tickets and an accomplice, each card is taken down after its 15 s turn and never inside it, the cards go up in the order their presenters first asked, and the displacement records are read back from the chain. Built against a kernel tree from before the fix it prints the open finding instead |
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

* `WAY-RT2 ok` - the kernel answered as the interface promises.
* `WAY-RT2-OPEN <id>` - a confirmed weakness, kept open for the report. The
  run still passes; the finding is the product.
* `WAY-RT2-NOTRUN` - a probe that did not get as far as its question (the kernel was built
  without the thing, or the probe was inconclusive). These lines used to say `ok ...
  (tolerated)` or `(probe inconclusive)`. `judge.sh` counts and lists them; they do not fail
  a run. On the redteam variant three probes say it: the two `io_uring` probes (no
  completion in 6 s) and the unprivileged user-namespace overlay (no user namespaces).
* `WAY-RT2-FAILED` (also from a child process: `tools/run-vm.sh` and `judge.sh` both look
  for the line, not only for an exit status), a kernel splat, or a run that did not finish
  what it was asked for fails the run. `judge.sh` requires each group's own line
  `WAY-RT2 group <name> done rc=0` and, as the last line of the battery,
  `WAY-RT2 done <the groups asked for> failed=0`.

`host-test.sh` tests the runner without a guest: the real dispatcher linked with stand-ins
for the groups, `judge.sh` on fourteen logs, and `run.sh` end to end with a stand-in for qemu.

The `handoff` group first ran in a guest on 2026-11-17 (kernel main 94344112b), in a full
run (zero open findings) and in `WL_RT2_GROUPS="wedge handoff"`: the clearing presenter's
`SHOW` failed `EAGAIN` after 94 refused calls, the card that was up came down 15.15 s after
it went up, the second in line was refused while the slot was free, and the chain held the
`DISPLACED` record, that presenter's `GAP` of one, and its `SHOWN` record a second later.

Severity ranking and reproductions live in `docs/review/redteam2.md`.
