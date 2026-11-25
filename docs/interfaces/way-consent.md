# Consent tickets and single-use tokens

Kernel branch `main`, built in with `CONFIG_WAY_CONSENT=y`, depending on Rust and
`SECURITY_WAY`. The authoritative interface is `include/uapi/linux/way_consent.h`. Logic
lives in `security/way/consent/`; the same seven pure Rust files are compiled by
`hosttests/way-consent/`. The device is `/dev/way-consent`, mode 0666. The eight ioctl handlers check the
calling task's current rights or identity, so opening or passing a file descriptor grants no Way right. With `way` absent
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
separate requesters. A recycled numeric pid gets a new pidfs identity (`task_tgid(current)->ino`),
which fails `Requester::same_process()` and does not match the ticket. Threads of the original process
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

LIST, READ, SHOW and ANSWER check `may_present_as()` (`way_consent_main.rs`): the presenter
needs non-agent principal id 0 and `acts_for` equal to the requester's `acts_for` uid, or
`acts_for` 0 (initial-namespace root) to present across users and relay its session's prompt.
LIST omits tickets that fail this check (returning an empty list to an agent); READ, SHOW and
ANSWER return `ENOENT`.
For ANSWER, `may_present_as()` is checked on both the caller and the presenter named by
`presenter_pidfd`. The kernel does not yet compare that process with the plane's nomination.
Under `may_present_as()`, a non-root-uid caller that still holds PRESENT cannot inspect or
answer another user's ticket. Ordinary login sessions on the installed image keep at most
MINT and CONSENT_ISSUE through their PAM session hook (`desktop/prompt/pam_way_rights.c` in
`common-session` and `common-session-noninteractive`); at setuid transitions and at exec, the
kernel removes MODEL_ADMIN, CONSENT_PRESENT, CONSENT_REDEEM and POLICY_ADMIN when a credential
has a non-root effective uid (`security/way/cred.c`, `way_rule_limit_euid`). The installed
image's udev rule keeps the device at root:way-requesters 0660 as a separate barrier.
READ, SHOW and ANSWER return `ENOENT` for both a foreign ticket and a missing
ticket, and submit the refusal to the audit chain, so the errno does not distinguish a
foreign ticket from a missing one.
POLL, WITHDRAW and REDEEM do the same for a caller (or, for REDEEM, a named
requester) that is not the ticket's requester (returning `EACCES` for another process's
live ticket against `ENOENT` for a missing one would reveal which sequential ticket
numbers are live). These `ENOENT` refusals are submitted to the audit chain as
`REFUSE_DEVICE` (device 2, the command), the same record for a foreign and a
missing ticket, subject to the chain's audit allowance. The requester's own calls return the
ticket's state error, including `EACCES` for redeeming its own ticket that is not approved.
LIST copies at most one entry per table slot into its fixed array of eight; a build-time
assertion (`way_consent_main.rs`) ensures the array holds at least `MAX_TICKETS` entries,
making its `EIO` bounds fallback unreachable.

ANSWER checks `CONSENT_PRESENT` on the caller. With `presenter_pidfd = -1` the caller is
the presenter; otherwise the supplied live peer must also hold `CONSENT_PRESENT`. This
supports a consent plane relaying the nominated prompt's answer. A descriptor does not
prove that the peer sent a message: the privileged relay authenticates that message. Its
right is the authority to relay it. The answer record's subject is the checked presenter;
the enclosing audit header stamps the actual ioctl caller.

### Binding the nominated presenter

The rights drop closes the measured same-uid path, including a direct ioctl after device
DAC is widened in a guest. Kernel nomination binding remains separate work. The current
SHOW call takes a ticket number (and zero reserved field), and ANSWER accepts a caller-supplied pidfd; neither
proves that the plane's nominated process authorized the operation. A caller that still
holds PRESENT could name the nominee's pidfd.

A sound kernel interface would let the root session supervisor, while holding
POLICY_ADMIN, register a live presenter pidfd, the active uid and session generation,
and the plane relay's live pidfd. The kernel would resolve both descriptors to stable
process identities, retain references, and revoke them on supervisor logout, session
switch or death. SHOW would be restricted to the registered presenter or relay for that
generation and bind the ticket to it. ANSWER would require the same live generation,
presenter identity and authorized caller, then clear the binding when the ticket is
final. A relay would still need to authenticate its own IPC peer; a pidfd supplied in an
ioctl does not tell the kernel who sent an IPC message. Restart, expiry, displacement,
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

These three are all the calls in `way` and `way-consent` that take a peer descriptor; all
three resolve it through one kernel function (`way_peer_task()` in `security/way/dev.c`), so
they share one rule. The refusal is
read from the descriptor's own flag before the peer is looked up. It is therefore the same
whichever thread the descriptor names (the group leader, another live thread, a thread that
has ended, a thread of another process) and it comes before every other answer about that
peer: before `ESRCH` for a dead one, `EPERM` for a presenter without the right, `ENOENT` for
a process that is not the requester and `EACCES` for a foreign principal. The order for a
descriptor is: `EINVAL` for a self-constant, `EBADF` for what is not a process descriptor,
`EINVAL` for a thread's, `ESRCH` for a process that is gone, then the call's own checks of
the peer. Linux `fcntl(F_SETFL)` does not modify `PIDFD_THREAD` (`O_EXCL`); name the process
with a descriptor opened without it, as `SO_PEERPIDFD` returns (`net/core/sock.c`).

"Gone" differs in two corners. The consent calls look at
the group leader: a process whose leader has exited is `ESRCH` as a consent peer, also while
its other threads still run, and an exited process not yet reaped is `ESRCH` too.
`WAY_IOC_PEER` has no such check: until the process is reaped it still answers with the
principal it had, and returns `ESRCH` after reaping.

Before 2026-11-17, the descriptor lookup resolved the thread group before checking
`PIDFD_THREAD`, so non-leader thread descriptors returned `ESRCH` on REDEEM and ANSWER
(first red-team battery, `consent_pidfd_games`) and `WAY_IOC_PEER` accepted leader thread
descriptors.
Holding a `/dev/way-consent` descriptor or a peer pidfd never borrows its opener's or peer's
rights for the caller. On the installed image, the login PAM session hook
(`desktop/prompt/pam_way_rights.c`, in `common-session` and `common-session-noninteractive`)
drops rights for non-root accounts (`pw_uid != 0`) to at most MINT and CONSENT_ISSUE, removing
PRESENT, REDEEM and the other six rights when the Way LSM is active. At setuid transitions and
at exec, the kernel also restricts a credential with a non-root effective uid to at most MINT,
CONSENT_ISSUE, AUDIT_READ, AUDIT_WRITE, DECIDE and MODEL_USE (`security/way/cred.c`,
`way_rule_limit_euid`), including paths that do not open a PAM session. Trusted-role
rights are removed; the remaining rights are
inherited until explicitly dropped, as described in [way-lsm.md](way-lsm.md).

| Right in an ordinary login process | Decision |
|---|---|
| MINT | Kept so the user can create a confined agent acting for that uid. |
| MODEL_ADMIN, MODEL_USE, DECIDE | Dropped; the user's desktop and shell do not administer models or call the kernel decision engine. |
| CONSENT_ISSUE | Kept so the user can request consent and mint an ISSUE-only agent. A ticket grants no action until the separate approval and redemption checks succeed. |
| CONSENT_PRESENT | Dropped; on the installed image, the root plane relay and root nominee keep it to present. |
| CONSENT_REDEEM | Dropped; on the installed image, the reviewed root executor keeps it to redeem tokens. |
| AUDIT_READ, AUDIT_WRITE | Dropped; the collector and fixed audit services have their own roles. |
| POLICY_ADMIN | Dropped; the root session supervisor owns nomination. |

The kernel does not audit the automatic credential reduction at setuid or exec:
service starts would otherwise emit records. A refused use of a removed
right is submitted to the audit chain (subject to the chain's audit allowance). A process with
effective uid 0 and a user's real uid can retain root rights only when it already held them
before the transition (such as a root process changing its real uid); a non-root process
cannot regain dropped rights through a setuid-root exec (`security/way/principal.h`,
`way_rule_limit_euid`).

If a ticket is answered directly on the device while the plane still thinks it
is waiting, the plane reads the kernel's ticket state on the requester's next
poll (`services/consent/consent_plane.c`, `consent_poll`). When it sees
`WAY_CONSENT_APPROVED` or `WAY_CONSENT_DENIED`, it records `agentd.consent.foreign_answer`
and, if that audit write succeeds, transitions the plane entry to withdrawn. The gate does not
run the action for such an answer. The kernel's own ANSWER record retains the actual ioctl
caller's identity. If the kernel ticket has moved past `APPROVED`/`DENIED` (for example
expired, withdrawn, redeemed or forgotten) before the requester's next poll, the plane does
not emit `agentd.consent.foreign_answer` and instead reports ordinary expiry when its own
deadline passes; it does not recover the earlier foreign answer from that state. That timing
remains open.

## Structures and ioctls

Input structures should be zero initialized, with the appropriate peer descriptor set
to **-1** for direct use. Ioctl fields use native byte order; the canonical hash input and
audit payload use little endian. There are no embedded user pointers or implicit padding.
Layouts are checked by both C and Rust; the generic misc-device compat path uses the same
layouts for 32-bit user space.

`way_consent_arg` is `u32 len; u8 text[52]` (56 bytes).
`way_consent_request` is `u8 verb[32]; u32 risk, nargs; way_consent_arg args[4]` (264 bytes).
Unused bytes in `verb` and `args`, unused argument slots, and input `reserved` fields are
required to be zero (non-zero values return `EINVAL`). A full 32-byte verb needs no
terminator; shorter verbs are zero padded with no non-zero byte after the first zero
(`unpadded()` in `way_consent_main.rs`).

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
at issuance. POLL is an ioctl to fetch an outcome, not `poll(2)` readiness: clients
poll periodically. Only an approved, unexpired ticket returns a token; all other states
return sixteen zero bytes. Remaining milliseconds are rounded up, and zero for final states.

## Request and hash

A verb is 1–32 lower-case ASCII letters, digits, dots or underscores. Risk is 1 (MUTATE),
2 (SYSTEM) or 3 (DESTRUCT); observation has no ticket. Up to four arguments, each at most
52 printable ASCII bytes (0x20–0x7e), are accepted. Nothing is truncated. Risk classification
comes from the request; the kernel does not check a verb against a risk registry, so
enforcing the registry's classification is the trusted executor's responsibility.

The kernel computes SHA-256 itself over:

```
u16 verb_length, verb bytes, u8 risk, u16 argument_count,
    for each argument: u16 length, argument bytes
```

Integers are little endian, with no terminators or padding. Argument boundaries, empty
arguments, risk and verb all affect the hash. REDEEM supplies both the verb and the full
32-byte hash. The kernel checks the supplied verb and hash against the ticket, not how the
caller computed them; the executor has to rebuild that hash from the action it has decoded and
is about to perform; copying the hash provided by the requester is not validation.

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
by another user's card is Issued again, keeping its deadline, requester, request, hash and
secret unchanged; see the next section. Wrong requester or missing right does
not spend an approval. A matching requester's structurally valid attempt with the wrong
secret, verb or hash burns the approved ticket, preserving the WayOS2 single-attempt rule.
Bad user pointers, non-zero `reserved` fields, non-zero bytes after the first zero in `verb`,
and invalid `requester_pidfd` descriptors are rejected before that attempt (other non-matching
verb strings are treated as `WrongVerb` and burn an approved ticket). Successful redemption
and its audit record are serialized under the table mutex; concurrent callers cannot obtain
two grants.

One deadline covers showing, answering and redeeming. The clock is `CLOCK_BOOTTIME`, so
suspending does not extend consent. The deadline itself is too late. Delayed work expires
unattended tickets; while live tickets exist it schedules its next run at most 1 second ahead
(clamped to 10–1000 ms near a deadline, or 100 ms while close cancellations are pending;
nominal workqueue timing). Every state-changing call also settles due expiry before acting.
There is no deadline extension after approval.

| Limit | Value |
|---|---|
| Ticket lifetime | 5–120 seconds |
| Retained tickets | 8 |
| Waiting for an answer | 4 globally, 1 per initial-namespace user |
| Shown cards | 1 globally, shared between users by turns |
| Turn of a shown card | 15 seconds (`WAY_CONSENT_TURN_MS`): not displaced for that long (unless expired, answered, withdrawn or closed), then kept only while no other user's card asks for the slot |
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

A failed REDEEM output copy returns `EFAULT` after consuming the approval. The kernel has no
way to undo that consumption, so an executor acts on a 0 return and does not retry an
indeterminate failure. As with other Linux copy-to-user interfaces, a failing copy may have
written a prefix of the output.

## One card, shared by turns

At most one ticket is Shown at any moment, and only a Shown ticket takes an answer. Since
2026-11-16, waiting cards share that single slot by turns:

- **A turn.** A card that goes up is not displaced for 15 seconds (unless it expires, is
  answered, is withdrawn or its issuing file closes first). Inside that turn a `SHOW` for
  another `Issued` ticket is refused `EBUSY`.
- **The line.** A presenter whose `SHOW` is refused `EBUSY` is in line from that call on, in
  the order of first asking, and keeps its place by asking again within 2 seconds
  (`< LINE_KEEP_NS`; asking once a second or faster is the intended use; a place that is not
  refreshed within 2 seconds lapses, so a presenter that went away does not hold other tickets
  up). A ticket without a place is behind every ticket that has one. The place belongs to the
  ticket: a new ticket starts at the end.
- **Whose turn.** The slot, when it is free or when the card that is up has had its turn,
  goes to the first in line. The `SHOW` of the first in line takes down a card that has had
  its turn. Asking faster, or at the exact moment a turn ends, does not jump ahead of an
  earlier active place in the line.
- **A displaced card.** Its ticket is Issued (1) again, with its deadline, requester, request
  and hash unchanged. No answer is taken for it: `ANSWER` fails with `ESTALE`. It has no place
  in the line until its presenter asks again, and then joins at the end. Shown again, it is an
  ordinary Issued card and can be approved and redeemed.
- **When no other waiting ticket asks for the slot, no displacement occurs.** A card stays up
  until it is answered, withdrawn, closed or expires. A single presenter that shows one card
  at a time (as the image's consent plane does) does not trigger a displacement on its own.

One user has at most one waiting ticket and at most four tickets wait globally, so the line is
a line of users. Under the table's turn rules (when the audit chain admits transitions), a card
whose presenter keeps asking within 2 seconds goes up after at most one turn per card ahead of
it: at most three turns (45 seconds), plus up to 2 seconds per earlier card in the line whose
presenter waits until the last moment (at most two such cards, as the shown card is not in the
line and does not delay its own displacement), plus the presenter's own polling interval. The
table simulations in `hosttests/way-consent/tests/turns.rs` check this bound for the tested
timing and reissue patterns. The last of four cards still has a whole turn inside
the longest life of a ticket (4 x 15 s against 120 s). A shorter ticket has no such assurance:
under sustained contention a ticket whose remaining life is shorter than the turns ahead of it
ends unanswered at its deadline.

What a contending presenter needs to do: repeat `SHOW` while it gets `EBUSY`; treat `READ` showing its card's
ticket Issued again, or `ANSWER` failing with `ESTALE`, as "my card is down", take the card
off the screen at once and ask again. A presenter that does not, leaves a card on its screen
that the kernel will take no answer for. The kernel still does not draw: "one card" is one
ticket that can be answered, and a presenter is trusted to match its screen to that state,
as before.

What this does not give: an uninterrupted card under contention. A presenter for another user
whose card waits can displace the card that is up once that card has had 15 seconds, even
while a user is still reading it. That is the price of preventing one user from holding the
slot indefinitely; waiting users then take turns in round-robin order. Nor does it lift the
other limits: four users with one waiting ticket apiece still fill the waiting places, and
three users who spend their full issue rate and keep their finished tickets for the minute can
still fill the table of eight.

The displacement is a transition with a record of its own, `CONSENT_DISPLACED` (0x47), written
before the change like every other; the `CONSENT_SHOWN` record of the card that takes the
place follows it, from the same call. If the chain refuses the second record, the call fails
(`EAGAIN` or `EIO`), the slot is free and the presenter that cleared it is first in line. A
place in the line is not a state of a ticket: taking, keeping or losing one makes no record.
A `SHOW` refused with `EBUSY` writes no audit record.

## Audit integration

The real `way_audit_record(u32, const struct way_kprincipal *, int, const void *, size_t)`
from `way` is called before every transition. No stand-in remains. Only a return of zero
allows commit. Audit throttling returns `EAGAIN` to the ioctl caller; other chain failures
return `EIO`. Timer and close paths retry. A non-changing refusal stays refused even when
the audit chain refuses its record. Missing-right, malformed and mismatched-peer requests are
rejected before the ticket transition path and do not produce `WAY_AUDIT_CONSENT_*` records
(missing-right and foreign-ticket refusals submit `WAY_AUDIT_REFUSE_DEVICE` records instead).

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
is the owner of the card taken down); the executor for redemption attempts. For timer work
(and expiries settled during an ioctl), the enclosing audit header stamps the executing task
(the worker or the ioctl caller) because `way_audit_record()` has no `NO_ACTOR` argument;
the consent payload's zero actor identity identifies expiry as autonomous. For close
cancellation the header likewise names whichever task settled it (the closing task, the retry
worker or the next ioctl caller), while the payload names the requester whose file ended.
Consumers need to distinguish subject, payload actor and executing task. See
[way-audit.md](way-audit.md) for chain and TPM guarantees.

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
| ENOENT | unknown or forgotten ticket; another requester's ticket on POLL, REDEEM or WITHDRAW, or a ticket outside the caller's or presenter's user binding on READ, SHOW or ANSWER |
| ESTALE | SHOW or ANSWER does not match the stored state; for ANSWER that includes a card that was displaced and is waiting again |
| EALREADY | withdrawal of a final ticket or a replayed redemption |
| ETIMEDOUT | redemption of an expired ticket |
| EKEYREJECTED / EBADRQC / EBADMSG | wrong secret / verb / hash; approval burns |
| EIO | audit failure or invalid entropy; no transition |
| EOVERFLOW | ticket or open-file identity counter exhausted |
| EFAULT / ENOTTY | bad user memory / unknown ioctl |

## Presenter, executor and service seam

The presenter reads the ticket, draws its immutable fields, records SHOW when the
card is before the user, then sends ANSWER. Where other presenters may ask for the slot, it
repeats SHOW while refused and takes its card down when the ticket is Issued again (above).
Arming delay, noun confirmation, session binding,
nomination, display isolation and input protection remain the privileged presenter's job.
The consent module has no in-kernel screen or keyboard path.

The executor authenticates the requesting connection, rebuilds the canonical request,
obtains the requester's token and pidfd, and calls REDEEM with its own REDEEM right. It
performs the action once after return 0 (enforced in the installed restart executor at
`services/gate/restart_executor_systemd.c`). This unit consumes authorizations; it does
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
| create | ISSUE runs in the actual requester. Pass its positive ticket id to the plane and keep the issuing file open. The plane validates READ's requester against its authenticated peer; it cannot issue a ticket claiming somebody else's identity |
| approve | SHOW followed by ANSWER(approve), with the nominated presenter's pidfd; the relay also holds PRESENT. The plane shows a card once and does not show it again after a displacement: when the plane is the sole presenter (as on the image) no displacement happens; elsewhere such a card ends unanswered at its deadline |
| reject | SHOW then ANSWER(deny), with the same presenter checks |
| cancel | WITHDRAW in the requester, or close the issuing file's last reference; a plane cannot impersonate the requester |
| redeem | requester POLLs, sends its token through the authenticated request, and executor REDEEMs with the requester's pidfd and independently built verb/hash |
| close | release the issuing file; execution success/failure is a separate services audit record, not a new kernel ticket state |

No id widening is needed. The shim's approve and redeem signatures need caller descriptors,
and redeem needs the token and decoded request. Risk comes from the trusted registry (the
kernel does not validate a verb against a registry). The old unstructured empty-verb cards
cannot be submitted as actionable tickets. A single old 160-byte argument does not fit one
52-byte slot: the service needs an agreed canonical split into up to four slots, shown
without truncation and reconstructed identically by the executor, or a separately reviewed
widening of this ABI. No services code was changed by the consent unit itself.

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
in each of the seven carried pure-Rust kernel source files (`hosttests/way-consent/tests/source_rules.rs`);
the host test Rust sources are GPL-2.0-only, while `hosttests/way-consent/run.sh` and the
guest tests under `tests/way-consent/` are GPL-3.0-or-later.

## Reproduction

From the outer repository root:

```sh
mkdir -p local/tmp/way-consent
export TMPDIR=$PWD/local/tmp/way-consent
sh hosttests/way-consent/run.sh
sh tests/way-consent/run.sh normal
sh tests/way-consent/run.sh off
WL_TEST_OUT=$PWD/local/tmp/way-consent/lsm-final sh tests/way-lsm/run.sh normal
WL_TEST_OUT=$PWD/local/tmp/way-consent/audit-notpm sh tests/way-audit/run.sh notpm
sh tests/way-consent/run.sh audit
```

The host tests build with the kernel Rust toolchain of the tool root
(`tools/toolroot-bin/cargo-kernel`, offline) and test the tree `WL_KERNEL_SRC` names (default
`linux/`). Each guest run script names its kernel variant of `kernel/variants.conf` and asks
`tools/kernel-out.sh` for it: `tests/way-consent/run.sh normal` and `off` boot `dev`, `audit`
boots `consent-test` (`way-consent-test.config` over `way-dev.config`, with
`way-hardening.config` as every variant), `tests/way-lsm/run.sh normal` boots `dev` and
`tests/way-audit/run.sh notpm` boots `audit`. With `WL_KERNEL_OUT` unset, `tools/kernel-variant.sh`
builds the variant from `linux/` in the Debian builder guest (the default builder,
`tools/kernel-builder.sh`) into `local/build/kernel-<variant>-guest` unless its stamp is current;
no kernel is built by hand. `way-consent.config` names only options `way-dev.config` already
sets, so `dev` stands for it (`kernel/variants.conf`). A suite given `WL_KERNEL_OUT` uses that build as it is, and the boot
check (`tools/kernel-guest-verify.sh --boot`) refuses a kernel built on this machine
(`WL_KERNEL_BUILDER=host-development`) in every mode.

The audit `notpm` verdict is deliberately UNANCHORED: hashes verify, and no TPM is attached.
Consent tests (`tests/way-consent/guest/consent.c`) cover ten normal scenarios, five
audit/failure scenarios, real chain records for ISSUED, SHOWN, APPROVED, DENIED, REDEEMED,
REDEEM_REFUSED, WITHDRAWN and EXPIRED (plus `REFUSE_DEVICE` for non-root SHOW and ANSWER),
and absence of `/dev/way-consent` with the LSM disabled. The ninth normal scenario,
`thread_descriptors_refused`, puts five thread descriptors (this process's leader, a second
live thread and an ended one; another process's leader and second thread) to REDEEM, the
presenter nomination and `WAY_IOC_PEER`, prints each errno and requires `EINVAL` fifteen
times with the ticket unchanged; it asks as the first scenario's user, because the kernel
keeps the issue rate of eight users. The tenth,
`nonroot_uids_show_answer_refused_and_audited`, checks five non-root uids (500, 2000, 60100,
65534, 100000) for `WAY_NONROOT_RIGHTS`, `EPERM` on SHOW and ANSWER, and matching
`REFUSE_DEVICE` records. The baseline host suite has 93 tests (20 unit tests in the kernel
logic files and 73 integration tests under `hosttests/way-consent/tests/`) plus Clippy with
warnings denied (12 of them, `hosttests/way-consent/tests/turns.rs`, are the turns: the rules
one by one and simulated attacks by one, two and three users). In a guest
the turns are judged by the `wedge` group of `sh tests/way-redteam2/run.sh normal`, with two
and three users of their own and the `DISPLACED` and `SHOWN` records read back from the real
chain. This unit does not claim a TPM integration test.

## Two-user image binding

No consent ioctl or kernel ticket rule changed for `way-seats`. On the installed image, agent
tickets are issued under the login account's uid and `image/guest/session` nominates the
active `seat0` account (uid 1000–60000 in group `way-prompt-desktop`). The per-uid waiting and
rate limits are therefore separate between the two users; the shown-card slot remains global
because one VT 8 kiosk owns the seat at a time. Under the turn rules the kernel shares the
slot between waiting users' cards; on the installed image, the consent plane is the sole
installed presenter and shows one card at a time, so normal image operation does not trigger
displacement. See [way-seats.md](way-seats.md).
