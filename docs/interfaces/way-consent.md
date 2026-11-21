# Consent tickets and single-use tokens

Kernel branch `main`, built in with `CONFIG_WAY_CONSENT=y`, depending on Rust and
`SECURITY_WAY`. The authoritative interface is `include/uapi/linux/way_consent.h`. Logic
lives in `security/way/consent/`; the same seven pure Rust files are compiled by
`hosttests/way-consent/`. The device is `/dev/way-consent`, mode 0666. Every ioctl checks the
current caller, so opening or passing a file descriptor grants no right. With `way` absent
from the boot-time LSM list the device is absent too.

It is built in because tickets and outstanding approvals belong to the security module's
lifetime. Being built in, it needs no symbol exported to loadable modules (the few the
security module exports with `EXPORT_SYMBOL_GPL` are listed in [way-lsm.md](way-lsm.md)). The fork's change to the shared Rust
misc-device abstraction is `register_with_mode`: existing registrations keep their default,
while consent can admit non-root callers without a privileged device setup helper.

## Identity and authority

ISSUE always stamps the **calling thread's credentials and thread group**. There is no input
requester field. Identity equality compares principal id, initial-namespace `acts_for` uid,
and the thread group's 64-bit pidfs identity. The numeric pid is only for display. Forked
children, including those with the same principal and inherited device descriptor, are
separate requesters. Recycled pids cannot claim a ticket. Threads of the original process
can poll it. Exec preserves process identity; unlike WayOS2, this interface has no separate
image generation. Use `O_CLOEXEC` when an exec should cancel tickets.

`way_consent_party` contains `u64 principal, ident; u32 acts_for, flags; s32 pid; u32 reserved`
(32 bytes). Output uids and pids are translated into the caller's namespaces. A vanished or
invisible process has display pid 0. On this x86-64 kernel, `ident` equals the inode number
of its pidfd. Audit payload identities use initial-namespace uids.

POLL and WITHDRAW accept only the original requester. REDEEM checks `CONSENT_REDEEM` and
also authenticates the requester before it can spend or burn a token:

- `requester_pidfd = -1`: the caller acts for itself. Another process with a copied token
  is refused with `ENOENT`, without consuming the approval.
- A process descriptor: a trusted executor acts for that live peer. Its kernel identity
  must equal the ticket's requester. The descriptor should come from `SO_PEERPIDFD` on the
  authenticated request connection, not from a numeric pid supplied in a message.

For a non-root session, LIST includes only tickets for the caller's `acts_for` uid; READ, SHOW and ANSWER also
require the presenter to have non-agent session principal id 0 with the requester's
`acts_for` uid. A trusted root service with principal id 0 may present across users
to relay its session's prompt.
For ANSWER the presenter named by the caller must satisfy the same user binding. The
kernel does not yet compare that process with the plane's nomination. A user with an
inherited PRESENT bit cannot inspect or answer another user's ticket. Ordinary login
sessions now keep only MINT and ISSUE through their PAM session path; the kernel also removes
PRESENT, REDEEM and POLICY_ADMIN when a task has a non-root effective uid. Guest udev policy keeps the device at
root:way-requesters 0660 as a separate barrier.
READ, SHOW and ANSWER return `ENOENT` for both a foreign ticket and a missing
ticket, and record the refusal, so the errno cannot reveal ticket existence.
POLL, WITHDRAW and REDEEM do the same for a caller (or, for REDEEM, a named
requester) that is not the ticket's requester: ticket numbers are sequential, so
`EACCES` for a live ticket of someone else against `ENOENT` for a missing one
told any process which tickets were live. Each such `ENOENT` is recorded as
`REFUSE_DEVICE` (device 2, the command), the same record for a foreign and a
missing ticket. The requester's own calls answer as before, including `EACCES`
for redeeming its own ticket that is not approved.
LIST copies at most one entry per table slot, so its fixed array of eight cannot
overflow; a build-time assertion keeps that true, and its `EIO` fallback is
unreachable.

ANSWER checks `CONSENT_PRESENT` on the caller. With `presenter_pidfd = -1` the caller is
the presenter; otherwise the supplied live peer must also hold `CONSENT_PRESENT`. This
supports a consent plane relaying the nominated prompt's answer. A descriptor does not
prove that the peer sent a message: the privileged relay authenticates that message. Its
right is the authority to relay it. The answer record's subject is the checked presenter;
the enclosing audit header stamps the actual ioctl caller.

### Binding the nominated presenter

The rights drop closes the measured same-uid path, including a direct ioctl after device
DAC is widened in a guest. Kernel nomination binding remains separate work. The current
SHOW call has only a ticket number, and ANSWER accepts a caller-supplied pidfd; neither
proves that the plane's nominated process authorized the operation. A caller that still
holds PRESENT could name the nominee's pidfd.

A sound kernel interface would let the root session supervisor, while holding
POLICY_ADMIN, register a live presenter pidfd, the active uid and session generation,
and the plane relay's live pidfd. The kernel would resolve both descriptors to stable
process identities, retain references, and revoke them on supervisor logout, session
switch or death. SHOW would accept only the registered presenter or relay for that
generation and bind the ticket to it. ANSWER would require the same live generation,
presenter identity and authorized caller, then clear the binding when the ticket is
final. A relay must still authenticate its own IPC peer; the kernel cannot infer a
message's sender from a pidfd supplied in an ioctl. Restart, expiry, displacement,
logout and two-user seat changes need explicit generation and reference lifetimes.
That changes the UAPI, per-session and per-ticket state, audit records and the plane's
turn protocol; it is left for a dedicated review rather than a small kernel patch.

Peer descriptors are snapshots of liveness and credentials during the call, as with
`WAY_IOC_PEER`. Non-pidfds return `EBADF`, dead peers `ESRCH`, and thread-specific pidfds
`EINVAL`. The self-constants `PIDFD_SELF_THREAD` and `PIDFD_SELF_THREAD_GROUP` also return
`EINVAL`; use `-1` for direct presentation. ANSWER checks reserved and answer value before
it resolves the presenter pidfd, so an invalid answer takes precedence over `EBADF`.

**A peer is a process, never one thread.** A ticket belongs to a thread group, a principal is
minted for a whole process, and the identity compared is the thread group's. So a descriptor
that names one thread (`PIDFD_THREAD`, whether from `pidfd_open(2)`, from `clone3(2)` with
`CLONE_THREAD` or from a file handle) is refused with `EINVAL` by every call that takes a
peer's descriptor:

| Call | Field | A thread's descriptor |
|---|---|---|
| `WAY_CONSENT_IOC_REDEEM` | `requester_pidfd` | `EINVAL`; the approval is neither spent nor burnt |
| `WAY_CONSENT_IOC_ANSWER` | `presenter_pidfd` | `EINVAL`; the card stays Shown and unanswered |
| `WAY_IOC_PEER` on `/dev/way` ([way-lsm.md](way-lsm.md)) | `pidfd` | `EINVAL`; nothing is written |

These three are all the calls that take one; all three resolve it through one kernel function
(`way_peer_task()` in `security/way/dev.c`), so they cannot come to differ. The refusal is
read from the descriptor's own flag before the peer is looked up. It is therefore the same
whichever thread the descriptor names (the group leader, another live thread, a thread that
has ended, a thread of another process) and it comes before every other answer about that
peer: before `ESRCH` for a dead one, `EPERM` for a presenter without the right, `ENOENT` for
a process that is not the requester and `EACCES` for a foreign principal. The order for a
descriptor is: `EINVAL` for a self-constant, `EBADF` for what is not a process descriptor,
`EINVAL` for a thread's, `ESRCH` for a process that is gone, then the call's own checks of
the peer. The flag cannot be taken off a descriptor; name the process with a descriptor
opened without it, which `SO_PEERPIDFD` always gives.

"Gone" differs in two corners, both as they were before this rule. The consent calls look at
the group leader: a process whose leader has exited is `ESRCH` as a consent peer, also while
its other threads still run, and an exited process not yet reaped is `ESRCH` too.
`WAY_IOC_PEER` has no such check: until the process is reaped it still answers with the
principal it had, and is `ESRCH` only after.

Until this was made so, the kernel looked a descriptor up as a thread group before it looked
at the flag. Only the leader thread's descriptor was `EINVAL` on REDEEM and ANSWER; that of
any other thread was `ESRCH`, a live thread reported as a dead peer (the finding
`consent_pidfd_games` of the first red-team battery), and `WAY_IOC_PEER` had no check at all:
it answered the leader thread's descriptor with the process's principal. Nothing was ever
granted or spent on a thread's descriptor.
Holding a descriptor never borrows its rights for the caller. The login PAM
session hook removes PRESENT and REDEEM, along with every other right except
MINT and CONSENT_ISSUE for every non-root account. The kernel also restricts every
non-root effective uid to MINT, CONSENT_ISSUE, AUDIT_READ, AUDIT_WRITE, DECIDE
and MODEL_USE, including paths that do not open a PAM session. Trusted-role
rights are removed; the remaining rights are
inherited until explicitly dropped, as described in [way-lsm.md](way-lsm.md).

| Right in an ordinary login process | Decision |
|---|---|
| MINT | Kept so the user can create a confined agent acting for that uid. |
| MODEL_ADMIN, MODEL_USE, DECIDE | Dropped; the user's desktop and shell do not administer models or call the kernel decision engine. |
| CONSENT_ISSUE | Kept so the user can request consent and mint an ISSUE-only agent. A ticket grants no action until the separate approval and redemption checks succeed. |
| CONSENT_PRESENT | Dropped; only the root plane relay and root nominee present. |
| CONSENT_REDEEM | Dropped; only the reviewed executor redeems tokens. |
| AUDIT_READ, AUDIT_WRITE | Dropped; the collector and fixed audit services have their own roles. |
| POLICY_ADMIN | Dropped; the root session supervisor owns nomination. |

The kernel does not audit the automatic credential reduction at setuid or exec:
each service start would otherwise emit a record. A refused use of a removed
right is recorded. A process with effective uid 0 and a user's real uid can
retain root rights, but only a root-triggered credential transition creates it.

If a ticket is answered directly on the device while the plane still thinks it
is waiting, the plane reads the kernel's final state on the requester's next
poll. It records `agentd.consent.foreign_answer` before returning a terminal
withdrawn outcome. The gate does not run the action for such an answer. The
kernel's own ANSWER record retains the actual ioctl caller's identity.
If the kernel expires the answered ticket before the requester's next poll,
the plane currently reports ordinary expiry; it cannot recover the earlier
foreign answer from the final kernel state. That timing remains open.

## Structures and ioctls

All input structures should be zero initialized, with the appropriate peer descriptor set
to **-1** for direct use. Ioctl fields use native byte order; the canonical hash input and
audit payload use little endian. There are no embedded user pointers or implicit padding.
Layouts are checked by both C and Rust; the generic misc-device compat path uses the same
layouts for 32-bit user space.

`way_consent_arg` is `u32 len; u8 text[52]` (56 bytes).
`way_consent_request` is `u8 verb[32]; u32 risk, nargs; way_consent_arg args[4]` (264 bytes).
Unused bytes, arguments and explicit reserved fields must be zero. A full 32-byte verb
needs no terminator; shorter verbs must be zero padded with no text after the first zero.

Magic `0xE8`; macro names are `WAY_CONSENT_IOC_` plus the name below. Request numbers are
separate from `/dev/way` peer query (0x01) and audit (0x40–0x42).

| Name | Number / direction | Structure / bytes | Inputs and outputs | Authority |
|---|---|---|---|---|
| ISSUE | 0x10 / IOWR | `way_consent_issue` / 272 | request, `u32 ttl_ms`; output `u32 ticket` | ISSUE |
| LIST | 0x11 / IOR | `way_consent_list` / 72 | output count, reserved, eight `{u32 ticket, state}` entries, oldest first | PRESENT and session binding |
| READ | 0x12 / IOWR | `way_consent_info` / 344 | input ticket, reserved; output state, remaining_ms, requester, hash[32], request | PRESENT and session binding |
| SHOW | 0x13 / IOW | `way_consent_ref` / 8 | `u32 ticket, reserved`; one card at a time, by turns (see "One card, shared by turns") | PRESENT and session binding |
| ANSWER | 0x14 / IOW | `way_consent_answer` / 16 | `u32 ticket, answer; s32 presenter_pidfd; u32 reserved`; answer 1 approves, 2 denies | PRESENT and session binding on caller and presenter |
| POLL | 0x15 / IOWR | `way_consent_poll` / 32 | input ticket, reserved; output state, remaining_ms, token[16] | original requester |
| REDEEM | 0x16 / IOWR | `way_consent_redeem` / 128 | input `s32 requester_pidfd; u32 reserved; token[16], verb[32], hash[32]`; output ticket, risk, requester | REDEEM and matching requester |
| WITHDRAW | 0x17 / IOW | `way_consent_ref` / 8 | ticket, reserved | original requester |

LIST includes issued and shown tickets, never tokens. READ gives the exact request hashed
at issuance. POLL is an ioctl to fetch an outcome, not `poll(2)` readiness: clients must
poll periodically. Only an approved, unexpired ticket returns a token; all other states
return sixteen zero bytes. Remaining milliseconds are rounded up, and zero for final states.

## Request and hash

A verb is 1–32 lower-case ASCII letters, digits, dots or underscores. Risk is 1 (MUTATE),
2 (SYSTEM) or 3 (DESTRUCT); observation has no ticket. Up to four arguments, each at most
52 printable ASCII bytes (0x20–0x7e), are accepted. Nothing is truncated. Risk classification
comes from the request; the trusted executor must enforce its registry's classification.

The kernel computes SHA-256 itself over:

```
u16 verb_length, verb bytes, u8 risk, u16 argument_count,
    for each argument: u16 length, argument bytes
```

Integers are little endian, with no terminators or padding. Argument boundaries, empty
arguments, risk and verb all affect the hash. REDEEM supplies both the verb and the full
32-byte hash. The executor must rebuild that hash from the action it has decoded and is
about to perform; copying the hash provided by the requester is not validation.

Tokens are opaque sixteen-byte values: a little-endian ticket number and 96 random bits.
ISSUE waits interruptibly for the kernel random generator to initialize before creating
a ticket. Secrets and hashes are compared without stopping at the first differing byte. Ticket ids
are positive, increasing u32 values and never reused within a boot; exhaustion returns
`EOVERFLOW`. They fit the existing services' 32-bit task-id wire field.

## State machine and lifetime

```
Issued (1) --SHOW--> Shown (2) --approve--> Approved (3) --redeem--> Redeemed (7)
    ^                  |  |                  |
    +----displaced-----+  +--deny--> Denied (4)
                                             +--wrong token/verb/hash--> Withdrawn (6)

Issued / Shown / Approved --deadline--> Expired (5)
Issued / Shown / Approved --WITHDRAW or last file close--> Withdrawn (6)
```

Denied, expired, withdrawn and redeemed are final. A shown ticket whose card was displaced
by another user's card is Issued again, unchanged in everything else; see the next section.
Wrong requester or missing right does
not spend an approval. A matching requester's structurally valid attempt with the wrong
secret, verb or hash burns the approved ticket, preserving the WayOS2 single-attempt rule.
Malformed blocks are rejected before that attempt. Successful redemption and its audit
record are serialized under the table mutex; concurrent callers cannot obtain two grants.

One deadline covers showing, answering and redeeming. The clock is `CLOCK_BOOTTIME`, so
suspending does not extend consent. The deadline itself is too late. Delayed work expires
unattended tickets; while live tickets exist it checks at most a second apart, with shorter
waits near a deadline. Every state-changing call also settles due expiry before acting.
There is no deadline extension after approval.

| Limit | Value |
|---|---|
| Ticket lifetime | 5–120 seconds |
| All retained tickets | 8 |
| Waiting for an answer | 4 globally, 1 per initial-namespace user |
| Shown cards | 1 globally, shared between users by turns |
| Turn of a shown card | 15 seconds (`WAY_CONSENT_TURN_MS`): sure of the slot that long, then only while no other user's card waits in line |
| Place in the line for the slot | kept 2 seconds after its presenter last asked (`WAY_CONSENT_LINE_MS`) |
| Issue rate | 3 per user in a sliding minute |
| Rate accounts | 8 users; a further user waits until an account is quiet for a minute |
| Final outcome retention | 60 seconds, or last close of its issuing open file |

Closing the last reference to the issuing open file cancels its live tickets and forgets
its final ones. Dup/fork/descriptor transfer retain that file; closing just one reference
is not cancellation. Sharing a file retains lifetime but does not convey polling identity.
If the audit refuses cancellation, bounded pending cancellations block further operations
until their records can be written. The timer retries them. A failed ISSUE output copy
uses the same cancellation path.

A failed REDEEM output copy returns `EFAULT` after consuming the approval. The executor
must act only on a successful return, and never retry an indeterminate action. As with
other Linux copy-to-user interfaces, a failing copy may have written a prefix of the output.

## One card, shared by turns

At most one ticket is Shown at any moment, and only a Shown ticket takes an answer. That has
not changed. What changed (red-team finding RT2-2, `docs/review/redteam2.md`) is how long one
user's cards may keep that single slot when another user's card waits: before, for ever,
because `SHOW` never gave way and a new ticket could be issued and shown the moment the last
one ended.

- **A turn.** A card that goes up is sure of the slot for 15 seconds. Inside the turn every
  other `SHOW` is refused `EBUSY`, exactly as before.
- **The line.** A presenter whose `SHOW` is refused `EBUSY` is in line from that call on, in
  the order of first asking, and keeps its place by asking again at least every 2 seconds
  (asking once a second or faster is the intended use; a place nobody asks for lapses, so a
  presenter that went away holds nobody up). A ticket without a place is behind every ticket
  that has one. The place belongs to the ticket: a new ticket starts at the end.
- **Whose turn.** The slot, when it is free or when the card that is up has had its turn,
  goes to the first in line. The `SHOW` of the first in line takes down a card that has had
  its turn. Asking faster, or at the exact moment a turn ends, buys nothing.
- **A displaced card.** Its ticket is Issued (1) again, with its deadline, requester, request
  and hash unchanged. No answer is taken for it: `ANSWER` fails with `ESTALE`. It has no place
  in the line until its presenter asks again, and then joins at the end. Shown again, it is a
  card like any other and can be approved and redeemed.
- **With nobody else waiting, nothing changes.** A card stays up for the whole life of its
  ticket. A single presenter that shows one card after another, as the image's consent plane
  does, never meets a displacement.

One user has one waiting ticket and at most four tickets wait in all, so the line is a line
of users, and a card whose presenter keeps asking is up after at most one turn of each card
ahead of it: at most three turns, 45 seconds, plus 2 seconds for each card ahead of it in the
line whose presenter holds back to the last moment (at most two: the card that is up cannot
delay its own displacement). This holds however many tickets the other users are issued,
however they time them, and whether they act alone or together. The last of four cards still
has a whole turn inside the longest life of a ticket (4 x 15 s against 120 s). A shorter
ticket has no such assurance: under sustained contention a ticket whose remaining life is
shorter than the turns ahead of it ends unanswered at its deadline.

What a presenter must do: repeat `SHOW` while it gets `EBUSY`; treat `READ` showing its card's
ticket Issued again, or `ANSWER` failing with `ESTALE`, as "my card is down", take the card
off the screen at once and ask again. A presenter that does not, leaves a card on its screen
that the kernel will take no answer for. The kernel still does not draw: "one card" is one
ticket that can be answered, and a presenter is trusted to match its screen to that state,
as before.

What this does not give: an uninterrupted card under contention. Any user whose own card
waits can have the card that is up taken down once that card has had 15 seconds, also the
card of a user who is still reading. That is the price of no user being able to keep the
others out; each then has a turn in every round. Nor does it lift the other limits: four
users with one waiting ticket each still fill the waiting places, and three users who spend
their full issue rate and keep their finished tickets for the minute can still fill the
table of eight.

The displacement is a transition with a record of its own, `CONSENT_DISPLACED` (0x47), written
before the change like every other; the `CONSENT_SHOWN` record of the card that takes the
place follows it, from the same call. If the chain refuses the second record, the call fails
(`EAGAIN` or `EIO`), the slot is free and the presenter that cleared it is first in line. A
place in the line is not a state of a ticket: taking, keeping or losing one makes no record.
A refused `SHOW` (`EBUSY`) makes none either, as before.

## Audit integration

The real `way_audit_record(u32, const struct way_kprincipal *, int, const void *, size_t)`
from `way` is called before every transition. No stand-in remains. Only a return of zero
allows commit. Audit throttling returns `EAGAIN` to the ioctl caller; other chain failures
return `EIO`. Timer and close paths retry. A non-changing refusal stays refused even when
its audit cannot be recorded. Missing-right, malformed and mismatched-peer requests are
rejected before the ticket transition path and do not produce consent records.

Kinds are defined centrally in `include/uapi/linux/way.h`:

| Kind | Number | Payload state / result |
|---|---|---|
| ISSUED | 0x40 | 1 / 0 |
| SHOWN | 0x41 | 2 / 0 |
| ANSWERED | 0x42 | 3 for approve or 4 for deny / 0 |
| REDEEMED | 0x43 | 7 / 0 |
| EXPIRED | 0x44 | 5 / 0 |
| WITHDRAWN | **0x45, added by consent** | 6 / 0 |
| REDEEM_REFUSED | **0x46, added by consent** | final or unchanged state / negative errno |
| DISPLACED | **0x47, added with the turns** | 1 / 0; the ticket is the one taken down |

`WAY_AUDIT_CONSENT_APPROVED` and `_DENIED` alias `_ANSWERED`. The payload's state tells them
apart. The provisional 0x101–0x108 stand-in numbers are gone.

`way_consent_record` is 104 bytes, all integers little endian:

| Offset | Field |
|---|---|
| 0 | u32 ticket |
| 4–7 | u8 resulting state, refusal code, risk, verb length |
| 8 | verb[32], zero padded |
| 40 | hash[32] |
| 72 | u64 requester principal |
| 80 | u64 requester pidfs identity |
| 88 | u32 requester acts_for |
| 92 | u32 requester flags |
| 96 | u64 actor pidfs identity, 0 for expiry |

The subject is the requester for issue, withdrawal and expiry; the presenter for show and
answer; for a displacement the presenter whose card took the place (the payload's requester
is the owner of the card taken down); the executor for redemption attempts. For timer work, the enclosing audit header
currently stamps the worker because the public record function has no NO_ACTOR argument;
the consent payload's zero actor identity identifies expiry as autonomous. For deferred
close cancellation the header likewise names the worker, while the payload names the
requester whose file ended. Consumers must distinguish subject, payload actor and executing
task. See [way-audit.md](way-audit.md) for chain and TPM guarantees.

`CONFIG_WAY_CONSENT_TEST` adds only two debugfs files: `audit_calls` counts consent audit
attempts and `audit_fail` refuses them before the real chain. It cannot fake a successful
record. The normal fragment does not enable it. Guest assertions read successful records
through `WAY_IOC_AUDIT_READ` and verify the real hash chain using the audit unit's verifier.
They also exhaust the real audit account and show that `EAGAIN` leaves approval unspent.

## Error summary

| Error | Meaning |
|---|---|
| EPERM | caller or nominated presenter lacks the required right |
| EACCES | the requester redeems its own ticket that is not approved |
| EINVAL | malformed request, unsupported risk, argument/TTL limits; a thread's pidfd (`PIDFD_THREAD`) or a `PIDFD_SELF_*` value where a peer is named |
| EBADF | a peer descriptor that is not a process descriptor |
| ESRCH | the process a peer descriptor names is gone |
| EBUSY | ISSUE: one waiting ticket per user. SHOW: another card is shown and inside its turn, or another card has waited longer for the slot; the caller is in line from then on |
| ENOSPC | waiting or retained-ticket cap |
| EAGAIN | issue rate/account limit, or real audit throttling |
| ENOENT | unknown or forgotten ticket; another requester's ticket on any call that names one |
| ESTALE | SHOW or ANSWER does not match the stored state; for ANSWER that includes a card that was displaced and is waiting again |
| EALREADY | withdrawal of a final ticket or a replayed redemption |
| ETIMEDOUT | redemption of an expired ticket |
| EKEYREJECTED / EBADRQC / EBADMSG | wrong secret / verb / hash; approval burns |
| EIO | audit failure or invalid entropy; no transition |
| EOVERFLOW | ticket or open-file identity counter exhausted |
| EFAULT / ENOTTY | bad user memory / unknown ioctl |

## Presenter, executor and service seam

The presenter reads the ticket, draws only its immutable fields, records SHOW when the
card is before the user, then sends ANSWER. Where other presenters may ask for the slot, it
repeats SHOW while refused and takes its card down when the ticket is Issued again (above).
Arming delay, noun confirmation, session binding,
nomination, display isolation and input protection remain the privileged presenter's job.
There is no in-kernel screen or keyboard path.

The executor authenticates the requesting connection, rebuilds the canonical request,
obtains the requester's token and pidfd, and calls REDEEM with its own REDEEM right. It
performs the action once only after return 0. This unit consumes authorizations; it does
not attach a token to arbitrary file writes or service-management syscalls. Confining
execution to a trusted executor remains necessary.

The table and the paragraph after it are the plan this document set out on 2026-11-14,
before the services were joined to the device. What was built is in [way-w1.md](way-w1.md)
("Request, presentation and execution", "Wire bounds and failure behavior"):
`services/compat/way_ticket_kernel.c` is the device adapter, built with
`make -C services BACKEND=kernel`; the stand-in `services/compat/way_ticket_stub.c` remains
for the default host build; and the services take one exact argument of 1–52 printable
bytes and refuse a larger one rather than split it. The plan mapped the six calls of
`services/compat/way_ticket.h` as follows:

| Service call | Device mapping and required change |
|---|---|
| create | ISSUE must run in the actual requester. Pass its positive ticket id to the plane and keep the issuing file open. The plane validates READ's requester against its authenticated peer; it cannot issue a ticket claiming somebody else's identity |
| approve | SHOW followed by ANSWER(approve), with the nominated presenter's pidfd; the relay also holds PRESENT. The plane shows a card once and does not show it again after a displacement: where only the plane presents (the image) none can happen; elsewhere such a card ends unanswered at its deadline |
| reject | SHOW then ANSWER(deny), with the same presenter checks |
| cancel | WITHDRAW in the requester, or close the issuing file's last reference; a plane cannot impersonate the requester |
| redeem | requester POLLs, sends its token through the authenticated request, and executor REDEEMs with the requester's pidfd and independently built verb/hash |
| close | release the issuing file; execution success/failure is a separate services audit record, not a new kernel ticket state |

No id widening is needed. The shim's approve and redeem signatures need caller descriptors,
and redeem needs the token and decoded request. Risk must come from the trusted registry.
The old unstructured empty-verb cards cannot be submitted as actionable tickets. A single
old 160-byte argument does not fit one 52-byte slot: the service needs an agreed canonical
split into up to four slots, shown without truncation and reconstructed identically by the
executor, or a separately reviewed widening of this ABI. No services code was changed by the
consent unit itself.

## Changes from WayOS2

The pure core keeps single-use approval ownership, constant-time token/hash comparisons,
canonical argument boundaries, bounded tables, injected time and record-before-commit.
Numeric verbs became checked names; risk is part of the hash; Linux credentials and pidfs
replace caller-supplied identities. The old global waiting, per-user waiting and rate limits
are retained. The single shown-card slot is retained too, but shared between users by turns
(above), which neither earlier tree had. Audit now includes the full hash and both parties' identities. A privileged
user-space presenter supplies the witness; the kernel no longer renders a modal card.
Linux file-reference lifetime replaces WayOS2's original-descriptor cancellation, and there
is no image-generation check across exec. Origin notes and GPL-2.0-only SPDX lines remain
in each carried kernel source file; host and guest tests are GPL-3.0-or-later.

## Reproduction

From the outer repository root, using the existing toolchain only:

```sh
mkdir -p local/tmp/way-consent
export XDG_RUNTIME_DIR=/run/user/$(id -u)
export DBUS_SESSION_BUS_ADDRESS=unix:path=$XDG_RUNTIME_DIR/bus
export TMPDIR=$PWD/local/tmp/way-consent
export WL_KERNEL_SRC=$PWD/linux WL_JOBS=8
sh hosttests/way-consent/run.sh
export WL_KERNEL_OUT=$PWD/local/build/kernel-way-consent
export WL_KERNEL_FRAGMENTS=$PWD/kernel/configs/way-consent.config
sh tools/build-kernel.sh dev
sh tests/way-consent/run.sh normal
sh tests/way-consent/run.sh off
WL_TEST_OUT=$PWD/local/tmp/way-consent/lsm-final sh tests/way-lsm/run.sh normal
WL_TEST_OUT=$PWD/local/tmp/way-consent/audit-notpm sh tests/way-audit/run.sh notpm
export WL_KERNEL_OUT=$PWD/local/build/kernel-way-consent-test
export WL_KERNEL_FRAGMENTS="$PWD/kernel/configs/way-consent.config $PWD/kernel/configs/way-consent-test.config"
sh tools/build-kernel.sh dev
sh tests/way-consent/run.sh audit
```

The audit `notpm` verdict is deliberately UNANCHORED: hashes verify, and no TPM is attached.
Consent tests cover nine normal scenarios, five audit/failure scenarios, every transition's
real chain record, and absence with the LSM disabled. The ninth, `thread_descriptors_refused`,
puts five thread descriptors (this process's leader, a second live thread and an ended one;
another process's leader and second thread) to REDEEM, the presenter nomination and
`WAY_IOC_PEER`, prints what each was answered and requires `EINVAL` fifteen times with the
ticket unchanged; it asks as the first scenario's user, because the kernel keeps the issue
rate of eight users. The baseline host suite has 88 tests
plus Clippy with warnings denied (11 of them, `hosttests/way-consent/tests/turns.rs`, are the
turns: the rules one by one and simulated attacks by one, two and three users). In a guest
the turns are judged by the `wedge` group of `sh tests/way-redteam2/run.sh normal`, with two
and three users of their own and the records read back from the real chain. This unit does
not claim a TPM integration test.

## Two-user image binding

No consent ioctl or kernel ticket rule changed for `way-seats`. The image now issues agent tickets under the actual login account uid and nominates only the active seat0 account. The existing per-uid waiting and rate limits are therefore separate between the two users; the shown-card slot remains global because only one VT 8 kiosk can own the seat. Since the turns were added it is shared between the users' cards by the kernel; on the image only the plane presents, one card at a time, so no card is displaced there. See [way-seats.md](way-seats.md).
