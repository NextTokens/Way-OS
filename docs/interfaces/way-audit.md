# The Way audit chain: interface as built

Kernel branch `main`. Code in `security/way/audit*.c`; the record layout and the user
interface are in `include/uapi/linux/way.h`, the in-kernel entry point in
`include/linux/way.h`. Where this page and the headers differ, the headers are right.

Part of `CONFIG_SECURITY_WAY`: there is no switch of its own. The chain starts when the `way`
module comes into force and does not exist when `way` is left out of the `lsm=` list.

## What it is

Every governance decision of the `way` module is a **record** of fixed size. Records are
numbered from 1 at each boot without holes, and each has a hash that covers the record and the
hash before it:

```
hash(n) = SHA-256( hash(n-1) || record n )        hash(0) = 32 zero bytes
```

The kernel keeps the newest 4096 records in a ring (1.4 MiB, allocated when the module comes
into force). Older records leave the ring; the numbering and the hash go on and never start
again within a boot. Whenever records were added, the hash of the newest one is **extended into
a register of the TPM**, and that extension is itself written down as a record. The register
can be extended but not set, so it holds a value that only this sequence of hashes leads to:
kernel memory can be rewritten, the register cannot be made to agree.

Nothing in the kernel audit path writes to disk. The image's dedicated
`way-auditlog` service reads and persists records beyond the ring.

## The record

320 bytes, every integer little endian. A stored or read record is followed by its 32-byte
hash (`struct way_audit_entry`, 352 bytes).

| Offset | Field | Type | Meaning |
|---|---|---|---|
| 0 | `version` | u16 | `WAY_AUDIT_VERSION`, 1 |
| 2 | `size` | u16 | 320 |
| 4 | `kind` | u32 | below |
| 8 | `seq` | u64 | position in the chain, from 1 |
| 16 | `boot_id` | 16 bytes | random, chosen once per boot |
| 32 | `time_ns` | u64 | nanoseconds since boot (`CLOCK_BOOTTIME`) |
| 40 | `subject` | `way_principal_name` | the principal the record is about (id, uid it acts for, flags) |
| 56 | `pid` | u32 | process id of the task that acted, initial namespace |
| 60 | `tid` | u32 | its thread id |
| 64 | `uid` | u32 | its real uid, initial user namespace |
| 68 | `euid` | u32 | its effective uid |
| 72 | `result` | s32 | 0 or a negative error number |
| 76 | `flags` | u16 | bit 0 `WAY_AUDIT_F_NO_ACTOR`: no task acted; `pid` to `euid` are 0 |
| 78 | `payload_len` | u16 | bytes of payload in use, at most 240 |
| 80 | `payload` | 240 bytes | depends on the kind; unused bytes are zero |

The kernel fills every field. `pid`, `tid`, `uid` and `euid` are its own view of the task that
was running, taken from the task and its own credentials (the real ones, `current_real_cred()`),
not from credentials it acts under for the moment: an overlay opens its real file under its
mounter's, and a refusal made there names the agent's uids beside the agent's process id. Where
nothing is overridden the two are the same. `NO_ACTOR` is set when a record is made
in an interrupt handler, and when the code that makes it knows that the running task is not
the one that asked (a signal the kernel sends later on a task's behalf).

`boot_id` comes from the kernel's random numbers at an early point of the boot. It only has to
differ between boots; it is not a secret.

### Kinds

| Value | Name | Subject | Payload |
|---|---|---|---|
| 0x0001 | `CHAIN_START` | none | `way_audit_start`: wall clock at start, ring size, register, kernel release. Always record 1 |
| 0x0002 | `ANCHOR` | none | `way_audit_anchor`: see the anchor below |
| 0x0003 | `ANCHOR_FAILED` | none | `way_audit_anchor_failed`: the record that was to be extended, the register, the stage (1 read, 2 extend); `result` is what the TPM interface returned |
| 0x0004 | `GAP` | the principal | `way_audit_gap`: events not recorded, time of the first and the last, and whether the count is a shared one |
| 0x0010 | `MINT` | the new agent; on refusal the principal that tried | `way_audit_mint`: the rights the agent holds, or on refusal the rights asked for. `result` 0 or `-EPERM` |
| 0x0011 | `DROP` | the principal | `way_audit_drop`: rights before and after |
| 0x0020 | `REFUSE_MODULE_LOAD` | the agent | `way_audit_refusal` |
| 0x0021 | `REFUSE_MODULE_REQUEST` | the agent | `way_audit_refusal`, `name` is the module asked for |
| 0x0022 | `REFUSE_BPF` | the agent | `way_audit_refusal`, `arg` is the bpf command |
| 0x0023 | `REFUSE_TRACE` | the agent | `way_audit_refusal`: target principal and pid with `arg` the ptrace access mode for ptrace; a kept or handed perf event has `name` `perf read` for read or mmap, `perf write` for ioctl, and `arg` 0 |
| 0x0024 | `REFUSE_SIGNAL` | the agent | `way_audit_refusal`: target principal and pid, `arg` the signal |
| 0x0025 | `REFUSE_IO_SIGNAL` | the agent that chose the file's owner | as `REFUSE_SIGNAL`; always `NO_ACTOR` |
| 0x0027 | `REFUSE_MODULE_UNLOAD` | the agent | `way_audit_refusal`, `name` is the module it asked to remove |
| 0x0028 | `REFUSE_KERNEL` | the agent | `way_audit_refusal`: `name` says which interface into the kernel (a lockdown reason in the kernel's words, a filesystem type, `kernel log`, `audit`, `connector`, `kexec`, or `io_uring credentials` when a personality lacks the caller's principal), `arg` the syslog action, the audit message type or the flags of `kexec_file_load(KEXEC_FILE_UNLOAD)`; 0 for the ring personality. The table is in `way-lsm.md` |
| 0x0029 | `REFUSE_WATCH` | the agent | `way_audit_refusal`: `arg` what was to be watched (`WAY_AUDIT_WATCH_*`: 0 permission events on one object, 1 a mount, 2 a filesystem, 3 a mount namespace, 4 what a fanotify group reports, where `fanotify_init` goes on with an unprivileged group; and for an agent using any group: 5 events read when privileged or a permission event is met, 6 any response write, 7 marks taken away from a group made privileged), `name` the filesystem type, or `fanotify` for 4 to 7; for 4, and for 5 when the read returns events (without process id or file), the record's `result` is `-EPERM` although the call itself succeeds |
| 0x0040 | `CONSENT_ISSUED` | requester | `way_consent_record` (104 bytes, defined in `linux/way_consent.h`) |
| 0x0041 | `CONSENT_SHOWN` | presenter | same |
| 0x0042 | `CONSENT_ANSWERED` | presenter | same; state 3 approves, state 4 denies |
| 0x0043 | `CONSENT_REDEEMED` | executor | same |
| 0x0044 | `CONSENT_EXPIRED` | requester | same; payload `actor_ident` is 0 |
| 0x0045 | `CONSENT_WITHDRAWN` | requester | same |
| 0x0046 | `CONSENT_REDEEM_REFUSED` | executor | same; result is the refusal errno |
| 0x0047 | `CONSENT_DISPLACED` | the presenter whose card took the slot | same; the ticket is the one whose card was taken down after its turn, state 1 (waiting again); see `way-consent.md` |
| 0x0048 to 0x005f | consent | | reserved |
| 0x0060 | `DECISION` | caller | `way_decide_record` (64 bytes): schema, safe mask, rule/model/final choices, confidence, authority and binding id; see `way-decide.md` |
| 0x0061 | `DECIDE_BIND` | administrator | eight little-endian u32: version (1), schema, schema version, authority, threshold, model CRC, parameter count, present; record sequence identifies the binding |
| 0x0062 | `DECIDE_REFUSED` | caller | schema id (u32 little endian); result `-EPERM` for a missing DECIDE or MODEL_ADMIN right |
| 0x0063 to 0x006f | decision core | | reserved |
| 0x0100 | `USER` | the writer | whatever the writer passed, opaque to the kernel |

Refusal records have `result` `-EPERM`. A refused look that asks not to be reported
(`PTRACE_MODE_NOAUDIT`, what reading `/proc/<pid>/stat` does) is still not recorded, as before.
A `DROP` that removes nothing makes no record. A `MINT` refused with `EBUSY` (more than one
thread) makes none either: that is a mistake of the caller, not a decision.

One thing changed in the module itself for the sake of the records: an open file now remembers
the uid its agent owner acts for (`struct way_file`, 8 bytes more per open file), so that a
refused I/O signal can name the agent in full.

## The in-kernel entry point

```c
int way_audit_record(u32 kind, const struct way_kprincipal *subject, int result,
                     const void *payload, size_t len);
int way_audit_record_seq(u32 kind, const struct way_kprincipal *subject, int result,
                         const void *payload, size_t len, u64 *seq);
```

- Returns **0 only when the record is on the chain**. On any other return nothing was written.
  A caller that must not act without a record ("record before transition") acts only on 0.
- May be called with spinlocks held, under RCU, with interrupts off and from interrupt
  handlers. It never sleeps and allocates nothing: it takes one spinlock with interrupts off,
  fills a slot of the ring and hashes 352 bytes. **Not** from a non-maskable interrupt
  (`-EINVAL` and a warning).
- `kind` must be 0x0010 or above and not `USER`; the kinds below 0x0010 are the chain's own.
  `len` is at most `WAY_AUDIT_PAYLOAD_MAX` (240). `subject` must not be NULL.
- The kernel stamps the running task as the actor, or `NO_ACTOR` outside task context. A
  caller in task context whose running task is not the actor has no way to say so through
  this function yet; inside `security/way` there is `way_audit_write()` with
  `WAY_AUDIT_HOW_NO_ACTOR`.
- `way_audit_record_seq()` also gives the record's sequence number, for a caller that needs
  to refer to its record later.
- Both are real functions, so they can be bound from Rust once `linux/way.h` is in
  `rust/bindings/bindings_helper.h`. `way_audit_record_seq()` is exported to loadable
  modules, GPL-only (`EXPORT_SYMBOL_GPL` in `security/way/audit.c`); `way_audit_record()` is
  not exported.

| Return | Meaning |
|---|---|
| 0 | the record is on the chain |
| `-EAGAIN` | the admission account is over its limit (below); the event was counted and the count will be stated in a `GAP` record |
| `-EINVAL` | bad `kind`, NULL `subject`, `len` too large, or called from a non-maskable interrupt |
| `-ENODEV` | the `way` module is not in force on this boot, or the kernel was built without it |

Reaching the TPM is not part of the return: 0 means "on the chain", and the extension follows
from a worker, typically within milliseconds.

## The limit per principal

An agent can be refused as fast as it can make system calls. Each principal (the 16-byte name:
id, uid, flags) has an account of **100 records at once and 10 more each second**. An event
beyond that is not recorded: the caller gets `-EAGAIN`, and the event is added to a count for
that principal. The count is written as a `GAP` record with the principal as subject

- before the principal's next record, or
- by a worker about one second after the first uncounted event,

whichever is first. A flood admits a burst of 100 events and then 10 per second. Each admitted
event can also flush one `GAP`, and the worker flushes remaining counts about once per second
(for agents' counts, within what their pool pays for; below).
The number of events that were not recorded is on the chain. The
refusal itself is never affected: an agent over its limit is refused all the same.

Minting and dropping have different transition behavior:

- a successful `MINT` record names the new agent but is charged to the minter's pre-mint
  principal (id 0 and its real uid for an ordinary caller). Minting fails with `EAGAIN`
  when that account is exhausted; the rejected attempt is counted in a `GAP`. This keeps
  fork-and-mint loops within one uid's budget without consuming another uid's account;
- a `DROP` is charged, but dropping rights never fails for it: over the limit the rights are
  dropped and the event is counted.

Accounts are a fixed table of 256, found by a hash (`jhash2`) of the principal's whole
16-byte name. (Until wave 10 it was a multiplicative hash of the id and the uid shifted into
the high word, which put consecutive uids about one slot apart per two uids, so a run of
users crowded each other's probe windows.) A principal's account is looked for in the eight
neighbouring places from where its name hashes to. An account that is full again and owes no
count may be handed to another principal, except a pool's in the worker's round in which it
named an agent free (below); one that is not full, or owes a count, stays its principal's.
When all eight places hold other principals' accounts that stay, the principal is charged to
one shared account, and the `GAP` record of what that account counts has an all-zero subject
and `shared` 1.

**One user holds at most two accounts, whatever it does**: its own (`{0, uid, 0}`) and its
agents' pool (`{0, uid, AGENT}`, below). Every principal acting for the user is charged to one
of the two, and the counts of its agents' refused events are kept inside the pool's account,
not in accounts of their own. Eight places are looked at per name, so one user, with however
many agents, cannot take all the places another user's account is looked for in: its agents'
floods do not push another user onto the shared account, do not make another user's dropped
events nameless and do not make another user's calls fail with `EAGAIN`. (Until wave 13 each
agent refused by its spent pool had its count kept in an account of its own until a `GAP`
stated it. One ordinary uid with 300 to 320 agents, refused together, took the table that way
in every worker round for as long as it kept on: the red-team probe `tests/way-redteam4`
`audit-cross` saw 107 of other users' events stated anonymously and 107 of their calls,
emits, consent issues and decisions, fail with `EAGAIN`; `tests/way-audit` saw every fresh
user that came to work during a ten-second flood get 8 to 10 records instead of its burst of
100. Refused events cost the flooder nothing, so its own allowance did not end it.)

Filling a principal's eight places now takes several users: accounts of at least four other
uids (eight names, two per uid) whose names hash there, each kept from being handed on by
staying below its full 100 (an account refills one record each tenth of a second, so that
takes some ten records a second) or by owing a count (being refused at least once a second). A root that controls many uids can do that: the hash and its seed are public, so it can
pick uids whose names land in the places of a chosen user's account, and push that user onto
the shared account. That user's records are then charged together with everyone else's
charged there (100 at once and 10 a second for all of them), so its calls can get `EAGAIN`
because of others' records, and its dropped events are stated in a `GAP` that names nobody.
Nothing goes uncounted; what is lost is who. A pool that is the shared account keeps no
agent's count: its agents' refused events are added to the shared account's own count.

**The agents of one user share a pool.** Every agent has an id of its own, and a holder of
`MINT` can make a fresh one about ten times a second (each `MINT` costs its unminted account a
record). With an account per agent, each mint would bring a fresh burst: one user could turn
a hundred mints into about 10,000 records in the first second and keep up about 1,000 a
second, enough to push every other record out of the ring. So a record whose subject (the
principal it is charged to) is an agent is charged to the **pool** of the user the agent acts
for: an account named `{id 0, acts_for, flags AGENT}`, which is no principal's name (agents
never have id 0 and a task without a principal has no flags). The pool has the size of any
account, 100 at once and 10 more each second, shared by every agent acting for that user,
whoever minted it. An event the pool refuses is counted under the agent's own name, in the
pool's account, which keeps the counts of up to four agents at a time; a place is free again
once a `GAP` has stated its count, so that `GAP` still names the agent. While four other
agents' counts wait there, the refused event is added to the pool's own count instead, which
the worker states as a `GAP` naming the pool (below). A user holds two accounts (its own and
its agents' pool) however many agents it makes; minting cannot fill the table.

**The pool pays for its agents' gaps.** Before each admitted record of an agent, that agent's
count is stated first, uncharged, as for any principal: at most one `GAP` per record. The
worker's round, about once a second, is where a user with many live agents could multiply
records: it used to state one `GAP` for every account that owed a count, uncharged, so one
unprivileged uid with ~250 live agents kept ~245 records a second on the chain and pushed the
4096-record ring out every ~17 s (red-team finding RT2-3). Now, in each round, the first agent
of a pool whose count is owed is named free; every further one costs the pool a record, like
the agents' own records; and a count the pool has no record left for is added to a count of
the pool's own instead. The free naming is the pool's, not its account's: a pool that has had
it keeps its account until the next round (otherwise, full and owing nothing, it could be
handed to another principal and come back in a fresh account, free again, in the same round),
and the shared account, when it stands in for pools, keeps no agent's count and so names none.
The worker states the pool's own count in the same round, right after the counts of its
agents, as a `GAP` whose subject is the pool,
`{id 0, acts_for, flags AGENT}`: the events of that user's agents, together, that no `GAP`
named one by one. Nothing is left uncounted; only the naming is coarser under a flood. A reader
that adds up a user's dropped events counts the `GAP` records of its agents and of its pool.

What one user can put on the chain, then, is bounded whatever it does:

| Charged to | At once | Each second |
|---|---|---|
| its unminted principal (`{0, uid, 0}`): its own records, its `MINT` records and refused mints | 100 | 10 |
| the pool of its agents (`{0, uid, AGENT}`): every record of every agent acting for it | 100 | 10 |
| `GAP` records, uncharged: at most one before each admitted record of an account that owes a count; in each round of the worker (about once a second) one for its own account, one naming one of its agents and one naming the pool. Further agents named by the worker are charged to the pool, inside its 10 | | up to 23 (10 + 10 + 3) |

Records other users' actions cause (a presenter's `CONSENT_SHOWN`, an executor's `REDEEMED`)
are charged to those users. Only `MINT` names a subject (the new agent) other than the
principal it is charged to (the minter), and only a `GAP` names a pool. Once the bursts are
spent, one user can keep up at most 43 records a second whatever it does (its own account: 10
records and a `GAP` before each, plus one a round, 21; its agents: 10 records, a `GAP` before
each, one named free and one for the pool each round, 22; a round starts at least a second
after the one before, and the free naming is once a round per pool, not per account the pool
has had), measured at 12.4 a second (99 records in an 8-second window) for 248
live agents of one uid by the red-team battery (`tests/way-redteam2`, group `pool`, wave 13;
about 20 a second before agents' counts moved into their pool). Pushing
history out of the 4096-record ring therefore takes one user about a minute and a half of
flooding after its two bursts of 100, many users less: many uids, not many mints. A collector that keeps the records (the image's) loses
none of it either way.

The price is fairness between the agents of one user: an agent that floods takes the pool
from its siblings for up to ten seconds. Their refusals and their actions stand; only their
records are counted instead of written, and a call that must have its record first (a consent
ticket's change, a decision) gets `EAGAIN`. Its refused events also take the pool's four places
for named counts, so a sibling's dropped events may then be stated in the pool's name instead
of its own. Agents that must not be able to do that to each other act for different users:
another user's accounts are out of one user's reach (above), unless a root that controls many
uids aims at them.

What this means for a service that writes `USER` records for others: all its records are
charged to its own principal, so it must do its own rationing between the agents it serves.

## The anchor

**Choice.** The chain is extended into a register of its own through the kernel's TPM
interface (`tpm_pcr_extend()`), not through the integrity subsystem's measurement of critical
data. Reasons:

- IMA measures critical data only when a policy rule says so. The rule is not there unless the
  command line asks for it, and loading a custom policy later replaces the built-in rules.
  The audit chain's anchor should not depend on a policy that root supplies.
- IMA keeps one entry in kernel memory for every measurement until user space removes it. An
  audit chain's extensions follow its events, so an agent's activity would drive that growth.
  Here nothing is kept beyond the ring.
- IMA's register is shared with every file it measures. Checking the audit chain would need
  the whole measurement list. With a register of our own, the audit records are enough.
- The worker needs to see each extension's result, to read the register first, and to order
  its own records around the extension. The TPM interface gives that directly.

What IMA would have given and this does not: the kernel itself keeping the full list of
extensions since boot, existing attestation tools that read that list, and the list carried
across `kexec`.

**The register** is `CONFIG_SECURITY_WAY_AUDIT_PCR`, default 13, range 8 to 15 (registers an
operating system may use that only a restart of the machine resets). It must differ from IMA's
(checked at build time). Nothing else may extend it once the kernel runs, and nothing should be
sealed to it, because it changes with every batch of records. The published registry of
register uses names a boot-time user for each of 8 to 15, so "reserved" is a statement about
the system, not something the TPM enforces: on a machine whose boot chain extends 13, pick
another one. Only the SHA-256 bank is checked. A TPM wants a digest for every bank it has, so
the other banks are extended with the same 32 bytes cut or zero-padded to their size.

**How.** One worker does all TPM work. When a record was added it

1. takes the newest record's number `S` and hash,
2. reads the register (`before`),
3. extends the register with `hash(S)`,
4. writes an `ANCHOR` record: `anchored_seq` = `S`, `index` (extensions so far, from 1),
   `before`, and `after` = SHA-256(`before` || `hash(S)`).

The worker always extends the newest hash, which covers every record before it. A slow TPM
therefore means fewer extensions, not a queue: order is kept because one work item never runs
twice at the same time, and nothing has to be stored for the TPM. An `ANCHOR` or
`ANCHOR_FAILED` record does not ask for another extension, so at rest the newest record is an
`ANCHOR` that the next extension will cover.

`ANCHOR` has a flag `BASE`: `before` was not the `after` of the previous extension, either
because there was none (index 1), because the previous one failed, or because **the register
held something else**. After index 1 that is a break, and every later `ANCHOR` carries the
number of breaks so far (`breaks`), so the fact stays on the chain when the record itself has
left the ring.

**Failures.** If reading or extending fails, the worker writes `ANCHOR_FAILED` with what the
TPM interface returned, forgets what the register should hold, lets go of the TPM, and tries
again after ten seconds or at the next record after that. The extension that then succeeds has
`BASE` and counts as a break. A lost extension is therefore visible in three ways: the
`ANCHOR_FAILED` record, the break counter, and, if the worker never runs again, records after
`anchored_seq` that no `ANCHOR` covers.

**Without a TPM** the chain works the same and says so: status `anchor` is
`WAY_AUDIT_UNANCHORED_NO_TPM` (or `..._NO_BANK` for a TPM without a SHA-256 bank, which
includes TPM 1.2), there are no `ANCHOR` records, and the verifier's verdict is `UNANCHORED`.
A TPM whose driver comes up later is found at the next record; the first extension then covers
everything recorded before. The anchor needs the TPM core built in (`CONFIG_TCG_TPM=y`, which
`SECURITY_WAY` implies); with the TPM core as a module the chain stays unanchored.

The worker runs on the freezable workqueue, so it does not meet a TPM that is powered down
for suspend.

**The way down.** At a power-off, reboot or kexec nothing is frozen, and the kernel shuts the
TPM down with every other device. A reboot notifier, which runs before any device is shut down,
sets a mark: from then on the work is not queued again, and the worker, which looks at the mark
between extensions, ends the one it has under way, makes the boot's last extension of the newest
record (if a record asked for one and the TPM did not fail in the last ten seconds), and stops.
The notifier waits for that last extension one second at most, so however many tasks append
records, the notifier itself waits no longer than that. What is anchored at the end is the
chain up to the newest record in the snapshot the worker takes, under the chain's lock, before
the last extension's TPM read. Records appended after that snapshot are not anchored: those
appended while that read and the extension are under way, and those appended later (by tasks
that still run, or by the kernel on its way down). Neither is anything after the last extension
that a TPM which does not answer within that second made; a
TPM command still under way is then bounded by the TPM driver's own timeouts, which the TPM's
shutdown waits for in any case. That changes nothing for the next boot: the register is reset
with the power, the kernel's records go with its memory, and what the next boot verifies is the
journal its collector kept (`way-auditlog.md`), which ends at the collector's own orderly stop,
before all of this.

After the mark a failure of the TPM is still an `ANCHOR_FAILED` record on the chain, but it is no
longer in the kernel log: a TPM the kernel is shutting down fails in the same way as a broken
one, and the two cannot be told apart then. So a TPM that really fails in the last second of a
boot goes unreported; that is accepted because nothing anchored then outlives the boot anyway.
A TPM that goes away during a run is a failure as above, with its warning (`tests/way-kshutdown`,
case `anchor-kill`).

## User interface: requests on `/dev/way`

Requests on the existing device and not files in the security file system, because

- a request is answered for the task that makes it, so a right is tested **when it is used**.
  A descriptor opened before a right was dropped, or handed to another process, supplies no
  authority of its own. A file interface could check each operation too; these requests keep
  that check together with the existing peer-query interface;
- the device is already what services use for the peer query, and exists where the security
  file system is not mounted;
- writing a record needs an answer (its sequence number), and reading needs a position.

The device stays mode 0666; each request checks the caller's Way right.
Global chain reads also require a Linux audit capability. Magic `0xE8`,
numbers `0x40` to `0x4f` are the audit chain's.

| Request | Right | Argument |
|---|---|---|
| `WAY_IOC_AUDIT_STATUS` 0x40 | `AUDIT_READ` and `CAP_AUDIT_READ` | out: `struct way_audit_status` |
| `WAY_IOC_AUDIT_READ` 0x41 | `AUDIT_READ` and `CAP_AUDIT_READ` | in/out: `struct way_audit_read` |
| `WAY_IOC_AUDIT_EMIT` 0x42 | `AUDIT_WRITE`; non-agents also need `CAP_AUDIT_WRITE` | in/out: `struct way_audit_emit` |

Missing authority returns `EPERM`. A minted agent uses its narrowed Way
`AUDIT_WRITE` right to emit its own `USER` telemetry after dropping Linux
capabilities; the kernel stamps the caller's identity. A non-agent also needs
`CAP_AUDIT_WRITE`, so an ordinary user cannot emit merely by inheriting a
right. This is the **self-mint path**: an ordinary user without any Linux
capability that holds the Way `MINT` and `AUDIT_WRITE` rights can mint an agent
of its own and emit through it. What that can cost the chain is the pool of
its agents above (100 records at once, 10 a second, whatever the number of
mints, and the `GAP` records the table above adds), not a fresh burst per agent. Global reads require both `AUDIT_READ` and
`CAP_AUDIT_READ`. The image grants its dedicated collector both Linux audit
capabilities for its startup boot-link record. Its long-running process drops
the Way `AUDIT_WRITE` right and `CAP_AUDIT_WRITE` (from its effective,
permitted, inheritable and ambient sets) and keeps its non-root account.

**Status** (192 bytes): record version and size, ring size, the anchor's state and last
error, the register, `boot_id`, `head_seq` and `head_hash`, `oldest_seq` and
`oldest_prev_hash` (the hash the oldest record in the ring chains from), `anchored_seq`,
`anchor_count`, `anchor_breaks`, `pcr_expected`, and the two counters of the limit: `dropped`
(events not recorded since boot) and `dropped_unstated` (those no `GAP` record has stated
yet).

**Read**: `seq` is the first record wanted (0: the oldest), `buf` the address of an array of
`struct way_audit_entry`, `count` its room. On return `seq` is the first record returned
(later than asked if that one has left the ring) and `count` the number written: in order,
without holes, at most 64 per request. Past the end `count` is 0. There is no blocking read
and no notification; a reader asks again.

**Emit**: `len` bytes of `payload` (at most 240) become a `USER` record whose subject is the
caller's principal and whose `pid`, `tid`, `uid`, `euid` are the caller's, as the kernel sees
them. `seq` returns the record's number. `EAGAIN`: the caller's principal is over its limit
and nothing was written. `EINVAL`: `len` too large or `reserved` not 0. A service cannot write
a record in another's name: whatever it says about anyone is payload. If copying the sequence
number back fails, `EFAULT` is returned but the record remains on the chain; callers must not
assume that retrying cannot duplicate it. Status and ioctl control fields use native byte order;
the records and their payloads use little endian.

## The verifier

`tests/way-audit/verify/`, a static C program with its own SHA-256, built by
`tests/way-audit/build.sh` as `way-audit-verify`. It needs `AUDIT_READ` and, when the chain is
anchored, access to `/dev/tpmrm0` (or `/dev/tpm0`); it asks the TPM itself with a
`TPM2_PCR_Read` command. It

1. reads the status and every record in the ring at one moment,
2. works every hash out again from `oldest_prev_hash` to the head, and checks numbering,
   sizes and `boot_id`,
3. checks every `ANCHOR` record: `after` is SHA-256(`before` || hash of the record it covers),
   each builds on the one before, indexes and breaks count up,
4. compares the register with the newest `ANCHOR`'s `after`.

| Exit | Verdict |
|---|---|
| 0 | `VERIFIED`: every hash holds and the register holds what the records lead to |
| 1 | `FAILED`: a record or hash was changed; the register holds something else; the register's continuity was broken at some point of this boot; the TPM refuses the chain; records still wait for the TPM after `--wait` milliseconds (default 2000); or the register was not zero before the chain's first extension (`--base-ok` accepts that, for a boot chain that uses the register, or after `kexec`) |
| 2 | `UNANCHORED`: every hash holds, but there is no TPM to vouch for it |
| 3 | the check could not be made (no right, no device) |

`--dump` prints one line per record. When the ring no longer holds record 1 the verifier says
that the history "starts at record N".

## What the anchor proves, and its limits

Call the adversary **root** when it can do what the kernel lets a privileged process do, and
**kernel** when it can read and write kernel memory or run code there.

- **Root cannot change a record or the chain.** There is no interface that does. (The test
  build has one; it is never in a normal image.)
- **Root can extend the register**, through the TPM device. That cannot make a false history
  verify. It makes the true one fail: the verifier reports the mismatch, the kernel notices at
  its next extension and records the break, and the break counter stays non-zero until the
  next boot. So root can destroy the anchor's value for the rest of a boot, loudly. Confining
  agents away from the TPM device is the supervisor's job (Landlock), and the kernel could
  refuse user-space extensions of this one register; neither is done here.
- **Root can make history leave the ring** by causing more than 4096 records. Under the limit
  one uid needs about a minute and a half for it (at most 43 records a second; agents
  of one uid share one pool, and the pool pays for naming their gaps, so minting more agents
  cannot take it past that: a second agent adds the pool's own GAP, one record a second, which
  the 43 already count, and further agents add nothing), many uids less, and it is itself recorded up to the point where it
  leaves the ring. Without a collector that keeps the records, what has left the ring is gone:
  the hashes still cover it, but nobody can read it.
- **Kernel can stop recording.** Code that patches out the calls records nothing from then on.
  No audit mechanism inside the kernel survives that; the anchor protects the past, not the
  future.
- **Kernel can rewrite records that are not yet in the register**: those after the newest
  `ANCHOR`'s `anchored_seq`, normally a few milliseconds' worth.
- **Kernel cannot rewrite anchored records unnoticed, if the verifier has the whole history
  since boot.** With every record since record 1, the verifier works the register out from
  zero. A different history gives a different value, and the register cannot be set. This is
  what the guest test `a_consistent_rewrite_is_caught_by_the_register` shows: every hash and
  every anchor record recomputed from inside the kernel, and the register still tells.
- **Once the ring has wrapped, the ring alone proves less.** The verifier checks that the
  visible suffix leads to the current register, but cannot authenticate the history before
  it. An adversary with kernel memory and TPM access could forge a suffix, extend its new hash
  from the present register, and lie about the earlier extensions and break count. Detecting
  that replacement needs the records since record 1. The image's collector reads for that: it
  begins each boot's cursor at record 1, appends the records still in the ring to a journal,
  and writes a collector gap record when the ring has already lost an earlier interval. When
  the journal is complete from record 1, its verifier derives the expected audit register from
  the journal and compares it with the live register. After a collector gap it reports a
  partial history; it cannot authenticate the missing interval (`services/auditlog/`,
  [way-auditlog.md](way-auditlog.md), "Verification and guarantees").
  What the journal does not cover, such as records lost before they were collected or an
  archive root deleted, is stated there ("Limits that remain").
- **No remote proof.** The live checks run on the machine they check and trust their own
  reading of the TPM. The collector stores TPM quotes of the register with its journal, signed
  by a key in the TPM, and a copied journal can be verified offline
  ([way-auditlog.md](way-auditlog.md), "Signed quotes"; [way-auditquote.md](way-auditquote.md));
  but the quote key is not bound to a machine, and an audit-only quote does not prove which
  kernel extended the register (way-auditlog.md, "Limits that remain"). There is no remote
  attestation.
- **Hibernation, `kexec`, and anything else that resets or carries the register** show up as a
  break or as a non-zero starting value. They are reported, not hidden; they are not handled
  specially.
- **The clock.** `time_ns` is the kernel's clock since boot and is as good as the kernel. The
  wall clock in `CHAIN_START` can be set by root and proves nothing.
- **The TPM path is not authenticated.** `CONFIG_TCG_TPM2_HMAC` is off in the development
  configuration, so an interposer on the TPM's bus is not detected.

## Why C

Plan section 5.3 puts logic in Rust and names audit record formats. This unit is C: a record is
made under a spinlock with interrupts off, from security hooks, and uses the SHA-256 library,
the TPM chip interface and an interrupt-work item to start the worker. Kernel Rust in this base
has no interface for the last three or for the hooks, and the record format has to be a C
header in any case, because user space reads it. What could move later is the limit's
arithmetic and the verifier.

## Tests

`tests/way-audit/`, run from outside, in a guest: `sh tests/way-audit/run.sh normal`, `tamper`
and `notpm`. See `tests/way-audit/README.md`.
