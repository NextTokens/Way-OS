# Second red-team review of the governance core

> **Current status (2026-11-18).** This is a historical record of kernel `b9c500eb0`
> (2026-11-16). Its three findings are fixed in the kernel that `kernel/series/` builds and
> each reproduction is now a regression of `sh tests/way-redteam2/run.sh normal`: RT2-1 and
> RT2-3 (outer commits "RT2-1 and RT2-3 marked fixed; ..." and "way-redteam2: RT2-1 and RT2-3
> reproductions become regressions - ..."), RT2-2 (outer commits "RT2-2 marked fixed; ..." and
> "way-redteam2: the RT2-2 reproduction becomes a regression test"). No finding of this battery
> is open. `tests/way-redteam2/README.md` says what each verdict requires; the probes it lists
> as not running on today's kernel variants show nothing either way. The text below describes
> the kernel as it was then.

Unit `way-redteam2`, 2026-11-16. A fresh, independent pass over kernel `main`
at `b9c500eb0` (waves 9 and 10 merged), after the first pass
(`docs/review/redteam.md`, findings RT-1 to RT-7) and the two fix waves that
followed it. The attacker is again an unprivileged local user or a confined
agent inside the project's own QEMU guests; nothing ran on the development
machine and no product code was changed by this unit.

The battery is `tests/way-redteam2/` (`sh tests/way-redteam2/run.sh normal`):
a standalone static program (`guest/rt2_*.c`) with five groups - `pool` (the
audit account table under a live-agent flood), `oracle` (foreign versus
missing tickets through every ticket-naming ioctl), `wedge` (the single
global shown-card slot), `routes` (the wave-10 refusal hooks from unusual
call paths), `regress` (short re-checks of the wave-9/10 fixes). Judged from
the serial log; every finding is printed as `WAY-RT2-OPEN <id>` and the run
still passes - the findings are the product.

**Correction, wave 12 (2026-11-17).** The battery was read line by line in wave 12 (unit
way-rtharness; `tests/way-redteam2/README.md`). Several of its lines could print without the
case having done its work: the 248-agent pool could pass with fewer agents than it named, the
twelve-agent pool had only an upper bound, a number of probes said `ok (tolerated)` whatever
happened, and the two io_uring probes this report calls inconclusive never completed because
the fixture asked for a second completion. Run honestly on kernel `main` at `a28e212b8`
(wave 12 merged), the results this report states still hold: the herd is whole at 248 agents
and stays under the bound of 22 records a second (20.2 in the merge run on that kernel;
every judged window of that day's runs, on `94344112b` and on `a28e212b8`, between 19.8 and
21.8); the twelve agents'
1,200 calls come to 100 admitted and 1,100 refused; both io_uring requests of an agent
complete with `EPERM`; no finding is open. Two probes still do not run on that kernel (open
by handle into tracefs, which exports no handles, and the user-namespace overlay, as the
variant has no user namespaces). `KEXEC_FILE_UNLOAD`, re-measured below as the documented
open item, is now refused `EPERM` for an agent (wave 12, unit way-gates2).

Where this pass started, per its brief: what the fixes of waves 9-10 changed
- the new refusal hooks (`security/way/enforce.c`: module unload, lockdown,
tracefs/debugfs/bpf-fs opens, fanotify marks, the kernel log, Linux audit
netlink), the per-user agent audit pool (`security/way/audit_limit.c`), the
uniform `ENOENT`, the device capability boundary (`security/way/dev.c`), and
the collector's capability drop (`services/auditlog`). New code is where new
bugs live; one of the three findings below is exactly there.

## Verdict

No S1 stood: nothing an unprivileged user or agent did crashed or wedged the
kernel (the serial logs stayed clean; the one recurring line is the
clocksource watchdog timeout under flood load, as in the first pass), and
every wave-9/10 fix this battery re-checked still holds. Three findings
stand: **one S2 in the new wave-10 code** (an overlay mount launders the
mounter's credentials past the tracefs/debugfs refusal - RT2-1), **one S2 on
the kernel interface's availability** (one unprivileged principal can hold
the single global shown-card slot forever - RT2-2), and **one S3 that
confirms a documented follow-up with a reproduction** (uncharged GAP
statements let one uid push the audit ring at ~250 records/s - RT2-3).

## Findings

Severity as in the first report: **S1** breaks a stated guarantee or
crashes/wedges the kernel or a privileged service from an unprivileged user
or agent; **S2** only with unusual setup or root; **S3** weaker than stated,
or documentation wrong.

### RT2-1 (S2; fixed in way-rt2fix-a) - an overlay mount opens tracefs and
debugfs for an agent: the hook judges the mounter, not the opener

* **What.** The wave-10 matrix says an agent "opens nothing on tracefs,
  debugfs or a bpf filesystem, wherever they are mounted", capabilities or
  not. `way_file_open()` keeps that promise by judging `file->f_cred` - the
  credentials of whoever opened the file. But for a file reached through an
  overlayfs mount, the kernel opens the **real** file under the credentials
  of whoever **mounted the overlay** (`with_ovl_creds()` wrapping
  `ovl_open_realfile()`, and `backing_file_open(..., current_cred())` inside
  it; `creator_cred` is `prepare_creds()` at mount time). The backing file
  carries the mounter's credentials as its `f_cred`, so the Way hook on the
  real tracefs/debugfs inode sees a non-agent and allows it - and the agent
  reads and enumerates the tree through the overlay.
* **Measured.** In the guest (`routes` group, `RT2-LS-11`): an agent that
  kept every capability, refused a direct `open` of
  `/sys/kernel/tracing/README` (`EPERM`, as promised), then
  * enumerated 512 bytes of the tracefs directory through an overlay whose
    lower layer was `/sys/kernel/tracing`,
  * enumerated 496 bytes of the debugfs tree the same way, and
  * opened the tracefs README through the overlay (its seq-file read
    returned no bytes through the backing path; the directory listings are
    the content that came through).
  The overlays were mounted by root for the probe. A second probe proved the
  overlay **mount itself needs no capability**: an unprivileged user in its
  own user and mount namespace mounted an overlay over tracefs (on the
  instance kernel, which builds user namespaces). That path is then stopped
  by ordinary DAC - tracefs and debugfs directories are root-only, so the
  plain user cannot even traverse to the lower files, with or without the
  overlay. With `CAP_DAC_OVERRIDE` (the capped-agent class), DAC is gone and
  the hole is open. So: an agent that kept root capabilities, plus an
  overlay mounted by any non-agent (root, or any user where a
  world-traversable lower exists) - the same class as RT-3 and RT-7, but it
  defeats the wave-10 fix that was written for exactly that class.
* **Where.** `linux/security/way/enforce.c:205-219` (`way_file_open`, the
  `f_cred` check), `linux/fs/overlayfs/file.c:28-64`
  (`ovl_open_realfile`/`with_ovl_creds`/`backing_file_open`),
  `linux/fs/overlayfs/super.c:1572-1575` (`creator_cred`).
* **Reproduce.** `sh tests/way-redteam2/run.sh normal` -> the `routes`
  group's three `WAY-RT2-OPEN RT2-LS-11` lines. For the capability-free
  mount half: `WL_RT2_VARIANT=instance WL_RT2_GROUPS=routes sh
  tests/way-redteam2/run.sh normal` (the instance variant builds user
  namespaces; that run also prints the DAC answer).
* **Suggested fix.** Judge the opening task as well as the file: in
  `way_file_open()`, for the three magics, refuse also when `current` is an
  agent and `file->f_cred != current_cred()` (the mounter's credentials
  arriving on a file the agent opened). That covers backing files without
  caring how the overlay was mounted. An upstream-shaped alternative is a
  check at `security_file_open` time on `file->f_path` of the *user* file,
  but the local check is one condition.
* **Fixed** (unit way-rt2fix-a, kernel branch `tmp/way-rt2fix-a`), by the
  suggestion in the form that holds under the overlay: `with_ovl_creds()`
  overrides the task's subjective credentials, so `current_cred()` is the
  mounter's there too, and the check uses the task's **real** credentials,
  which overriding never changes. `way_file_open()` refuses when either the
  file's `f_cred` or `current_real_cred()` is an agent's, for the three
  filesystems, so a backing file (overlay, FUSE passthrough) is judged by
  the task that asked whoever mounted. Nothing changes for a non-agent.
  `docs/interfaces/way-lsm.md` ("However the file is reached") has the
  rule and what stays outside (a non-agent that opens or serves the file
  for the agent; a merged overlay listing a non-agent holds open at the
  same moment). The `routes` group is now the regression test: on the
  fixed kernel the agent's open of the tracefs README through root's
  overlay is `EPERM`, and its `getdents64` of the tracefs, debugfs and
  (new) bpf-filesystem overlays is `EPERM` (the lower layer is opened when
  the merged directory is read); plain root still reads the overlay file
  and lists all three (512, 496 and 48 bytes). The capability-free half
  (`RT2-LS-12`) fails the run instead of printing OPEN when the agent gets
  through. On the instance variant (`WL_RT2_VARIANT=instance
  WL_RT2_GROUPS=routes`, which needed `run.sh` to accept a run of one
  group) the unprivileged user still mounts the overlay, and its agent is
  answered `EACCES` by the file modes before the Way hook is asked, as on
  `main`: that half stays carried by DAC, and the hook's part in it is the
  root-made overlay case above.

### RT2-2 (S2 on the default kernel interface; the image's device mode and
plane carry it; fixed in way-rt2fix-b) - one principal can hold the single
global shown-card slot forever, denying every other user a card

* **What.** The consent table allows exactly one `Shown` card at a time,
  globally, and nothing bounds how long one principal may keep that slot: a
  ticket's life is up to 120 s, `SHOW` never preempts, and the issue rate
  (3 per user per sliding minute) is more than enough to re-issue and
  re-show forever. A caller the kernel interface accepts as a presenter of
  its own session (non-agent, principal id 0, the requester's `acts_for` -
  on the default device modes and default inherited rights, any process of
  any user) can hold the slot indefinitely; every other user's `SHOW` -
  including a privileged root presenter's - is refused `EBUSY` for as long
  as the attack runs. Their tickets then wait until their own deadlines and
  expire: no one else can get an action approved.
* **Measured.** In the guest (`wedge` group, `RT2-CO-2`), two full cycles
  with the state traced by a root `LIST` watcher: the attacker's 6 s ticket
  shown at 1.0 s; the victim's `SHOW` and the **root presenter's** `SHOW`
  both `EBUSY`; the slot freeing only when the attacker's ticket expired;
  the attacker re-issuing (ticket 2 of 2 within its budget) and re-showing;
  the victim refused again. With 120 s tickets the same loop is one issue
  every two minutes, forever.
* **Where.** `linux/security/way/consent/table.rs:629-643` (`show()`:
  `Refusal::Busy` when any ticket is `Shown`, one global slot),
  `limits.rs` (`MAX_TTL_NS` 120 s, `RATE_ISSUES` 3 per minute),
  `docs/interfaces/way-consent.md` ("Shown cards 1 globally"; the seats note
  explains the slot is global because one kiosk owns the seat - a reason
  for serialising displays, not for letting one principal park on the slot
  with no card in front of anyone).
* **Scope.** On the shipped image ordinary users cannot open
  `/dev/way-consent` (udev 0660 root:way-requesters) and the prompt only
  shows tickets the plane itself issued, so the image's DAC and the plane's
  selection carry this - the same single point of failure RT-2 named when
  it asked for the modes to ship with the kernel. On the kernel interface
  the image is built over (mode 0666, every right inherited until dropped),
  any unprivileged user can run it, and it denies not one user's
  confidentiality but every other user's consent.
* **Reproduce.** `sh tests/way-redteam2/run.sh normal` -> the `wedge` group
  (`WAY-RT2-OPEN RT2-CO-2`, with the `root list` trace lines around it).
* **Suggested fix.** Bound the slot per user: a per-`acts_for` shown-time
  quota, or let a waiting presenter's `SHOW` displace a card that has been
  up longer than an arming period (a few seconds), or charge the shown slot
  per user as the waiting limit already is.
* **Fixed** (unit way-rt2fix-b, kernel branch `tmp/way-rt2fix-b`), by the
  second suggestion with an order added: a shown card is sure of a turn of
  15 s; after it, the `SHOW` of the first presenter in a line takes it down
  and its ticket is Issued again, deadline unchanged. The line is made by
  asking (a refused `SHOW` takes the next place, kept while its presenter
  asks again within 2 s), so a new ticket of the user whose card was just
  up is behind every card that waited, and asking faster buys nothing. One
  card is Shown at any moment, as before; the displacement has an audit
  record of its own (`CONSENT_DISPLACED`, 0x47). A card whose presenter
  keeps asking is up after at most one turn of each card ahead of it
  (three at the most). `docs/interfaces/way-consent.md`, "One card, shared
  by turns", has the rule, what a presenter must now do, and what it does
  not give (an uninterrupted card under contention). The fix is for the
  shown slot only: four users with one waiting ticket each still fill the
  waiting places, and three users at their full issue rate can still fill
  the table of eight, so users acting together can still keep another user
  from being issued a ticket; that older limit is stated in the same
  section. The `wedge` group is
  now the regression test: on the fixed kernel the victim's card went up
  6012 ms after the hog's when the hog's 6 s ticket ended (the hog's next
  card, asking every millisecond, stayed behind it), a 120 s card was taken
  down at 15000 ms, and with two users passing the slot between them the
  victim's card was up 15032 ms after the accomplice's, against 16883
  faster requests by the hog; the same test on kernel `main` at
  `b9c500eb0` fails both scenes. It prints `WAY-RT2-OPEN RT2-CO-2` only
  when built against a kernel tree from before the fix.

### RT2-3 (S3; the wave-10 follow-up list already knows the mechanism - this
pass confirms it on `main` with a reproduction and measures it; fixed in
way-rt2fix-a) - one
unprivileged uid can still push the audit ring at ~250 records/s through
uncharged GAP statements

* **What.** GAP statements are appended without admission
  (`way_audit_state_gap()` calls `way_audit_append_locked()` directly), once
  per second for every account that owes a count. One uid that mints ~250
  live agents whose refused events keep a count pending in nearly every
  account of the 256-entry table sustains ~240 records/s on the chain - far
  above the "100 at once and 10 a second" the interface prices for one
  user, and enough to push the 4096-record ring out every ~17 s.
  `way-audit.md` still says pushing history out of the ring "takes many
  uids because of the limit (agents of one uid share one pool, so minting
  more agents does not help)"; the follow-up list already corrects this in
  prose (~256 GAP/s with hundreds of live agents). This battery turns that
  note into a measured, repeatable case.
* **Measured.** In the guest (`pool` group, `RT2-AU-1`): 1956 records in an
  8 s window (244.5/s; 1877 `GAP` + 79 admitted `REFUSE_BPF`) from one
  unprivileged uid through 248 live agents; the kernel counted ~2.49
  million dropped events by the end of the run. An independent SHA-256
  re-check of the whole visible chain (4096 records) verified under the
  flood - the chain's integrity is not the issue, only its retention. An
  innocent user's consent `ISSUE` went through first time in the control,
  flood and recovery phases (`ok=1 eagain=0` each): the shared-account
  pressure this pass hunted for did **not** materialise for a second user -
  the fairness claim holds for the victim measured.
* **Where.** `linux/security/way/audit_limit.c:137-150`
  (`way_audit_state_gap`, uncharged), `audit_limit.c:219-238`
  (`way_audit_gap_fn`, the per-second sweep), `docs/interfaces/way-audit.md`
  (the "many uids" paragraph, and the "bounded whatever it does" table).
* **Reproduce.** `sh tests/way-redteam2/run.sh normal` -> the `pool`
  group's `WAY-RT2-OPEN RT2-AU-1` line with the window numbers.
* **Suggested fix.** As the follow-up says: state a GAP at most every N
  seconds per account, or charge GAP statements to the pool; then correct
  the `way-audit.md` prose.
* **Fixed** (unit way-rt2fix-a, kernel branch `tmp/way-rt2fix-a`), by the
  second suggestion, where the multiplication was: the worker's round.
  In each round (about once a second) the first agent of a pool whose
  count is owed is named free, every further one costs the pool a record,
  and a count the pool has no record left for is added to a count of the
  pool's own, stated as one `GAP` whose subject is the pool
  (`{id 0, uid, AGENT}`). The `GAP` before an agent's next admitted record
  stays uncharged (at most one per record). So one user's agents keep up
  at most 22 records a second (10 records, a `GAP` before each, one named
  free and one for the pool each round), and one user whatever it does
  at most 43; nothing goes uncounted. `docs/interfaces/way-audit.md` ("The
  pool pays for its agents' gaps", the bound table, the ring paragraph and
  the threat-model line) states the real bound. The `pool` group is now
  the regression test: on the fixed kernel the same 248 live agents of
  one uid put 162 records on the chain in the 8.0 s window (20.2 a second:
  80 `REFUSE_BPF`, 90 `GAP` of which 8 named the pool), against 1956 on
  `main`; it fails above 22 a second (with one second of slack at the
  window's edges), when no `GAP` names the pool, or when a dropped event
  is still unstated after the flood (none was, of 2.49 million).

## What was attacked and held

All in the guest, on the `redteam` variant built from `linux/` main by
`tools/kernel-out.sh` (the `instance` variant for the user-namespace half),
judged from the serial log and the kernel log.

* **The uniform ENOENT (RT-6's fix, now on every call).** A foreign live
  ticket and a missing one answer identically through READ, SHOW, ANSWER,
  POLL, WITHDRAW and REDEEM (self and with a pidfd), from three kinds of
  stranger: a same-uid session stranger (for the requester-bound ops; its
  READ/SHOW/ANSWER are the session presenter's by design), an other-uid
  stranger, and an agent that kept PRESENT and REDEEM. Every pair produced
  exactly one `REFUSE_DEVICE` record each, and the two records were
  indistinguishable except for time and sequence (kind, result, payload,
  subject and actor fields all equal) - 21 pairs verified across the run.
* **The per-user agent pool (RT-5's fix).** Twelve agents of one uid
  emitting 100 `USER` records each admitted exactly one burst (100) and had
  1100 attempts refused with `EAGAIN`, each refusal counted - the pool
  holds on `main`.
* **The device boundary (RT-2/RT-AU-4's fix).** An ordinary user without
  capabilities: `AUDIT_STATUS` and `AUDIT_READ` `EPERM`, `AUDIT_EMIT`
  `EPERM`; its own principal queryable, a foreign principal `EACCES`
  (`/dev/way` shows an unprivileged caller only its own principal); `LIST`
  sees no tickets.
* **The wave-10 observation routes, from the direct paths.** An agent with
  every capability was refused: module unload (`EPERM` with a
  `REFUSE_MODULE_UNLOAD` record; plain root passes the hook and gets
  `ENOENT` for a missing module), `kexec_file_load` of a file (`EPERM`;
  `KEXEC_FILE_UNLOAD` answered 0 like plain root - the documented open
  item, re-measured), the kernel log (`syslog` READ_ALL and SIZE_BUFFER,
  `/dev/kmsg` read-open), a fanotify mark on a whole mount and a
  permission event on one object. A netlink audit `AUDIT_USER` message
  went through, a state request was refused, and a **batched** sendmsg
  carrying one of each was refused whole. Held-open descriptors still read
  (documented), an inotify watch was allowed while the content stayed
  refused (documented), a single-file mark without permission events was
  allowed (documented).
* **The chain under fire.** While ~245 records/s flowed, the visible chain
  re-verified from an independent SHA-256 implementation (4096 records),
  reads stayed ordered, and the kernel log stayed clean apart from the
  recurring clocksource watchdog line under flood load (noted by the first
  pass as host scheduling, and it recovered).
* **The collector capability drop** (`services/auditlog/platform.c`,
  `al_drop_audit_write`): cleared from the effective, permitted and
  inheritable sets and lowered from the ambient set, in a unit with
  `NoNewPrivileges=yes`, a non-root account and a bounding set without
  `CAP_SETPCAP` - reviewed in code and already carried by the auditlog
  unit's own guest regression; nothing new found.
* **Inconclusive, not judged.** The two io_uring probes (an `OPENAT` of a
  tracefs file and a netlink audit `SENDMSG`, both `IOSQE_ASYNC`) never
  completed in the minimal ring this battery builds; they are supervised
  and report inconclusive rather than pass or fail. The hooks' direct
  equivalents are covered above. Also inconclusive: writing one's own
  `uid_map` from inside a new user namespace is denied by this kernel's
  `map_write` (the writer must hold `CAP_SYS_ADMIN` in the target
  namespace, `kernel/user_namespace.c`), so the unprivileged-namespace
  probe establishes the same single-own-uid mapping through a root-side
  writer; the namespace it produces is the ordinary unprivileged one.

## Reproduction

```sh
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export TMPDIR=$PWD/local/tmp/way-redteam2 WL_KERNEL_SRC=$PWD/linux

# the battery (kernel: the redteam variant, built from linux/ main by
# tools/kernel-out.sh when absent or stale)
sh tests/way-redteam2/run.sh normal

# the user-namespace half of the overlay finding (instance variant):
WL_RT2_VARIANT=instance WL_RT2_GROUPS=routes sh tests/way-redteam2/run.sh normal
```

The existing suites still pass from the same tree (no product code was
changed): `sh tests/way-lsm/run.sh normal`, `sh tests/way-audit/run.sh
notpm`, `sh tests/way-consent/run.sh normal` - all three `run-vm: PASS` on
2026-11-16 after the battery.

Judging: `WAY-RT2 ok` - behaved as the interface promises; `WAY-RT2-OPEN
<id>` - confirmed weakness, kept open for the report; `WAY-RT2-FAILED`, a
missing `WAY-RT2 done all failed=0`, or a kernel splat fails the run. The
final full run: `run-vm: PASS`, 102 `ok` lines, 5 `OPEN` lines (RT2-AU-1
once, RT2-CO-2 once, RT2-LS-11 three times), zero failures.
