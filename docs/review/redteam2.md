# Second red-team review of the governance core

Unit `way-redteam2`, 2026-11-16. A fresh, independent pass over kernel `main`
at `b9c500eb0` (waves 9 and 10 merged), after the first pass
(`docs/review/redteam.md`, findings RT-1 to RT-7) and the two fix waves that
followed it. The attacker is again an unprivileged local user or a confined
agent inside the project's own QEMU guests; nothing ran on the development
machine and no product code was changed by this unit.

The battery is `tests/way-redteam2/` (`sh tests/way-redteam2/run.sh normal`):
a standalone static program (`guest/rt2_*.c`) with five groups (pool, oracle,
wedge, routes, regress), judged from the serial log. Every finding below has
a reproduction that runs in a guest; each is reported by the battery as
`WAY-RT2-OPEN <id>` and the run still passes, as with the first pass.

Where this pass started, and why: the brief said to start from what the
fixes changed - the new refusal hooks (`enforce.c`: module unload, lockdown,
tracefs/debugfs/bpf fs opens, fanotify marks, the kernel log, Linux audit
netlink), the per-user agent audit pool (`audit_limit.c`), the uniform
`ENOENT` on every ticket-naming call, the device capability boundary
(`dev.c`), and the collector's capability drop (`services/auditlog`).

## Findings

Severity as in the first report: **S1** breaks a stated guarantee or
crashes/wedges the kernel or a privileged service from an unprivileged user
or agent; **S2** only with unusual setup or root; **S3** weaker than stated,
or documentation wrong.

(findings are filled in as the guest runs confirm them; the skeleton ids)

### RT2-CO-2 (wedge, candidate S2) - the single global shown-card slot can be
held forever by one principal

* **What.** The consent table allows exactly one `Shown` card at a time,
  globally (`limits.rs`/`table.rs`, `Refusal::Busy`), and nothing bounds how
  long one principal may keep that slot: a ticket's deadline is up to 120 s,
  and the issue rate (3 per user per sliding minute) is more than enough to
  re-issue and re-show forever. A caller that the kernel interface accepts
  as a presenter of its own session (non-agent, principal id 0, the
  requester's `acts_for`; on the default device modes and default rights,
  any process of the user) can issue a 6 s ticket, show it, never answer,
  and repeat. Every other user's card - and the root presenter's - is then
  refused `EBUSY` for as long as the attack runs.
* **Where.** `linux/security/way/consent/table.rs` (`show()`,
  `Refusal::Busy`, one `Shown` ticket), `way_consent_main.rs` (`show()`'s
  session binding), `docs/interfaces/way-consent.md` ("Shown cards 1
  globally").
* **Reproduce.** `sh tests/way-redteam2/run.sh normal` -> the `wedge` group
  (`WAY-RT2-OPEN RT2-CO-2`).
* **Scope.** On the shipped image ordinary users cannot open
  `/dev/way-consent` (udev 0660 root:way-requesters) and the prompt only
  shows tickets the plane itself issued, so the image's DAC carries this,
  exactly like RT-2's ceiling-model finding; on the kernel interface the
  image is built over (mode 0666, every right inherited until dropped) any
  unprivileged user can run it. Unlike RT-2 this is not one user's
  confidentiality but every other user's consent availability, sustained.
* **Suggested fix.** Charge the shown slot per `acts_for` user rather than
  globally, or bound how long one user may hold it (a per-user shown-time
  quota), or make the waiting presenter's `SHOW` expire an abandoned card
  after an arming period.

### RT2-AU-1 (S3, documented follow-up confirmed with a reproduction) - one
unprivileged uid can still put hundreds of records a second on the chain
through uncharged GAP statements

* **What.** GAP statements are appended without admission
  (`audit_limit.c`, `way_audit_state_gap`), once per second for every
  account that owes a count. One uid that mints ~250 live agents whose
  refused events keep a count pending in every account of the 256-entry
  table keeps ~250 GAP records/s flowing - far above the "100 at once and 10
  a second" the interface prices for one user, and enough to push the
  4096-record ring every ~16 s. `way-audit.md` still says pushing history
  out of the ring "takes many uids because of the limit (agents of one uid
  share one pool, so minting more agents does not help)"; the follow-ups
  already know the GAP path breaks that prose (~256/s with hundreds of live
  agents). This pass confirms it on kernel main with a reproduction and
  measures the rate.
* **Where.** `linux/security/way/audit_limit.c:137-150`
  (`way_audit_state_gap`, uncharged), `way_audit_gap_fn` (the per-second
  sweep), `docs/interfaces/way-audit.md` (the "many uids" paragraph).
* **Reproduce.** `sh tests/way-redteam2/run.sh normal` -> the `pool` group
  (`WAY-RT2-OPEN RT2-AU-1` with the measured window).
* **Suggested fix.** As the follow-up says: state a GAP at most every N
  seconds per account, or charge GAP statements to the pool; and correct the
  prose.

## What was attacked and held

(filled in from the run)

## Reproduction

```sh
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export TMPDIR=$PWD/local/tmp/way-redteam2 WL_KERNEL_SRC=$PWD/linux
sh tests/way-redteam2/run.sh normal
# the debug kernel, if wanted:
sh tests/way-redteam2/run.sh debug
```

The kernel is the `redteam` variant of `kernel/variants.conf` (built from
`linux/` main by `tools/kernel-out.sh` when absent or stale): the store built
in, engine and decide as modules, fanotify and `kexec_file_load` for the
capped-agent routes. Judging: `WAY-RT2 ok` - behaved as promised;
`WAY-RT2-OPEN <id>` - confirmed weakness, kept open; `WAY-RT2-FAILED` or a
kernel splat fails the run.
