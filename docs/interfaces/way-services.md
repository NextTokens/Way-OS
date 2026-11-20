# The services next to the kernel: consent plane and action gate, as built

Code in `services/`, tests in `tests/way-services/`. This page is what the next units code
against. Where it and the headers differ, the headers are right.

The old tree's consent plane (`agentd`), consent prompt (`wayconsent`) and agent action gate
(`wayagent`) are carried here as C code, behind a small shim that gives them their message
passing and tells them who is calling. Everything runs as ordinary processes; nothing here
needs root, and nothing is installed.

```sh
make -C services            # into local/build/way-services/plain
make -C services SAN=1      # the same under the sanitizers, into .../san
sh tests/way-services/run.sh        # builds both, runs every test in both
```

| Program | What it is |
|---|---|
| `agentd` | The consent plane: cards, their state machine, limits, the claim. Endpoint `agentd` |
| `wayconsent` | The consent prompt, presented on a terminal |
| `wayagent` | The action gate and verb registry. Endpoint `wayagent` |
| `wayagent-cli` | Asks the gate for one verb and waits for the outcome |
| `way-session` | Stands where the session supervisor will stand: announces a session, starts and nominates the prompt |

| Directory | Contents |
|---|---|
| `services/compat/` | The shim (`way_ipc`, `way_proc`) and the seams to the kernel (`way_rights`, `way_audit`, `way_ticket`) with their stand-ins |
| `services/consent/` | The ported consent headers, the plane, the prompt's rules and the terminal presenter |
| `services/gate/` | The wire protocol, the registry, the handlers, the gate, the executor seam, the client |

Every ported file names its origin path and the old tree's commit, `a581659e`.

## 1. The shim

`services/compat/way_ipc.h`. The old services were written against named ports, a blocking
call with exactly one reply, and a kernel that named the owner of a reply port.

| Old | Here |
|---|---|
| `SYS_PORT_CREATE(name)` | `way_endpoint_create(name, &ep)` |
| `SYS_RECEIVE` → `[src_port][message]` | `way_receive(ep, &msg, timeout_ms)` → message, reply handle, sender |
| `SYS_SEND(src_port, reply)` | `way_reply(&msg, buf, len)` |
| `SYS_PORT_LOOKUP` + `SYS_CALL` | `way_call(name, req, len, reply, cap, attach_fd)` |
| `SYS_PORT_OWNER`, `wayos_port_owner_ids` | `msg.sender`; `way_handle_owner(handle, &peer)` |
| a null signal to a pid | `way_proc_alive(pidfd)` |

- **Endpoints.** A Unix `SOCK_SEQPACKET` socket `<name>.sock` in the directory named by the
  environment variable `WAY_RUNTIME_DIR` (absolute; no default). Names are 1 to 32 characters
  of `a-z 0-9 - _`. The name belongs to whoever holds a lock on `<name>.lock`: a second
  creator gets `-EADDRINUSE`, and a socket file left by a dead owner is replaced.
- **A call is one connection.** The request goes out, one reply comes back, the connection
  ends. `way_call` waits `WAY_CALL_TIMEOUT_MS` = 30,000 ms from its start, the old kernel's
  bound; `way_call_bounded` takes another bound. Results: the reply's length, or `-ENOENT` (no
  such endpoint), `-ETIMEDOUT`, `-EPIPE` (the server ended the call unanswered), `-EMSGSIZE`.
- **A reply handle names one call and no later one.** `way_reply` answers once; a second
  reply, or a reply after the caller left, is `-ESTALE`. `way_msg_done` releases a received
  message and ends an unanswered call.
- **Sizes.** One message is at most `WAY_MSG_MAX` = 4096 bytes in either direction; a longer
  one is refused, never cut. The protocols keep their own, older limits (sections 4 and 5).
- **One attachment.** A request may carry one descriptor: a reply handle (`way_reply_fd`) or a
  process descriptor. The protocol says which. More than one is not a request.
- **A silent client cannot hold a server.** A connection that has not sent its request is kept
  aside for at most 2 s (16 at a time, oldest dropped) while others are served.
- **Not there:** a send with no reply. Every message arrives on a connection, so every message
  has an accountable sender.

`services/compat/way_proc.h` has process descriptors (`way_proc_alive`, `_hold`, `_drop`,
`way_proc_of_pidfd`, `way_proc_self`), the clock and the log line. `way_clock_ms` is
`CLOCK_BOOTTIME`: time spent suspended counts, so a card does not outlive its deadline because
the machine slept.

## 2. The identity rule

**Who sent a message is what the kernel says about the connection, never a field of the
message.**

```c
typedef struct {
    uint32_t pid;    /* for people and log lines only: pid numbers are reused */
    uint32_t uid;    /* effective uid when the peer connected   (SO_PEERCRED) */
    uint32_t gid;
    uint64_t proc;   /* this exact process: the inode of its pidfd; 0 = nobody */
    int      pidfd;  /* a descriptor for the process             (SO_PEERPIDFD) */
} way_peer_t;
```

- `proc` is the value the old code got from a kernel that never reused a pid. A pidfd's inode
  number names one process for the life of the boot (pidfs, Linux 6.9 and later, 64-bit
  inode numbers; the build asserts 64 bits). **Every comparison the old code made on a pid is
  made here on `proc`.** `pid` is printed and nothing else.
- Liveness is read from a held descriptor (`way_proc_alive`), not from a signal to a number.
- A kernel that cannot name a peer process (no `SO_PEERPIDFD`, no pidfs) makes
  `way_endpoint_create` fail with `-ENOTSUP`: the services do not start on guesses.
- A peer the server cannot see (pid 0 from another pid namespace) is nobody and its message is
  dropped. A failed lookup yields uid and gid `0xFFFFFFFF`, never zeros.

**Passing on who is waiting.** The gate proves to the plane that the original requester is
still waiting by attaching that requester's reply handle to its own call. The plane asks the
kernel about the handle with `way_handle_owner`, which accepts only:

1. an `AF_UNIX` `SOCK_SEQPACKET` socket,
2. that is the **accepted side** of a connection to a bound endpoint: it has a bound name of
   its own and its peer has none. Peer credentials belong to whoever called `connect()` or
   `listen()`; without this rule a sender could connect to some service and pass that socket
   off as a call *from* that service;
3. whose caller has not hung up: an ended call is `-ESTALE` and names nobody.

A caller that half-closes its connection counts as gone. What the rule does not prove is which
endpoint the call was made to: any accepted connection the sender holds will do. The old
kernel proved no more (any live port of the asker's passed).

**Naming a process to the plane** (the prompt to nominate, a session's leader) is done by
attaching its process descriptor. The pid in the message is a label that must match it.

## 3. The seams

Each is one header with one stand-in implementation; the kernel units replace the stand-ins,
and no caller changes. The unit tests replace them at link time with their own.

### Rights: `way_rights.h`

```c
int way_rights_of(int pidfd, uint32_t *rights);   /* a failed lookup gives 0 rights */
int way_rights_self(uint32_t *rights);
int way_rights_shrink(uint32_t keep);             /* rights only shrink */
int way_policy_check(const char *domain, uint32_t risk);    /* 1 allow, 0 deny, -1 approval */
int way_peer_may_read(const way_peer_t *peer, int fd);      /* 1 yes */
```

| Bit | Name | Asked by | Old source |
|---|---|---|---|
| 2 | `WAY_SVC_RIGHT_PROCESS` | gate, of itself (`proc.*`) | `CAP_PROCESS` |
| 3, 4, 5 | `..._IPC`, `..._AI`, `..._NET` | gate, of itself (`llm.chat`) | `CAP_IPC`, `CAP_AI`, `CAP_NET` |
| 6 | `WAY_SVC_RIGHT_FS` | gate, of itself (`fs.*`, `service.restart`) | `CAP_FS` |
| 7 | `WAY_SVC_RIGHT_AGENT` | plane, of whoever raises a card | `CAP_AGENT` |
| 16 | `WAY_SVC_RIGHT_SESSION` | plane, of whoever announces a session | effective uid 0 (the greeter) |
| 17 | `WAY_SVC_RIGHT_NOMINATE` | plane, of whoever nominates the prompt | being pid 1 |

These are the old capability classes, kept at their old positions so audit lines keep their
meaning. They are not the kernel module's `WAY_RIGHT_*` bits; see section 8.

**The stand-in (`way_rights_stub.c`) protects nothing.** A process's rights are the names in
`WAY_STUB_RIGHTS` (`process,ipc,ai,net,fs,agent,session,nominate`) in the environment it was
started with, read from `/proc/<pid>/environ`; a process without the variable holds none.
Policy allows everything except the domains in the gate's own `WAY_STUB_POLICY_DENY` (deny) and
`WAY_STUB_POLICY_APPROVE` (only with approval). `way_peer_may_read` compares owner, group and
other bits with the peer's uid and primary gid, and refuses where an access list or an unknown
group could decide otherwise. Any local process can start another with any environment.

### Audit: `way_audit.h`

```c
int way_audit_emit(uint32_t category, uint32_t severity, const char *key, const char *val);
```

Returns the record's own sequence number, greater than zero and never repeated, or a negative
errno. The services depend on exactly that: a card's correlation is the sequence number of its
first record, and a refused emit stops the change it would have recorded. Keys are cut at 63
bytes and values at 159, as the old kernel cut them. The stand-in appends
`<seq> cat=<n> sev=<n> pid=<emitter> key=<key> val=<value>` to `$WAY_RUNTIME_DIR/audit.log`
under a file lock; it is not tamper-evident and never refuses for rate.

### Consent ticket: `way_ticket.h`

The kernel object behind a card. Each call stands where the old plane made a task system call.

| Call | When | Old call |
|---|---|---|
| `way_ticket_create(verb, args, requester, uid, wait)` → id | a card is raised | `SYS_TASK_CREATE` and two state events |
| `way_ticket_approve(id)` | the prompt approves | `SYS_TASK_APPROVE` |
| `way_ticket_reject(id)` | the prompt denies | `SYS_TASK_REJECT` |
| `way_ticket_cancel(id)` | a waiting card expires or is withdrawn | `SYS_TASK_CANCEL` |
| `way_ticket_redeem(id)` | the approval is claimed | none: new |
| `way_ticket_close(id, ok, why)` | an approved or claimed card ends | `SYS_TASK_APPEND_EVENT` |

The id is the card's task id on the wire: greater than zero, rising, 32 bits. The stand-in
keeps tickets in the plane's memory and enforces only the order of the calls.

### Executor: `services/gate/restart_executor.h`

```c
int way_restart_exec(const char *service, char *why, unsigned why_cap);
```

Called at most once per approved card, after the claim, with a name of at most 20 letters,
digits, `-` or `_`. `wayagent` is linked with `restart_executor_unattached.c`, which refuses
(`no service manager attached`): **an approved restart on a real system fails until an
executor that asks the service manager is written.** The tests link the same gate with an
executor that writes down what it was asked.

## 4. The consent plane protocol

`services/consent/agentd_consent.h`. A request is a 4-byte verb and a payload; a reply is a
signed 4-byte status and, on success, a payload. Every message fits the old 256-byte frame.

| Verb | No. | Payload | Attachment | Who may | Success |
|---|---|---|---|---|---|
| `TASK_CANCEL` | 13 | task id | | nobody: a card is not cancelled | |
| `TASK_APPROVE` | 14 | task id | | the nominated prompt | 0 |
| `TASK_REJECT` | 15 | task id | | the nominated prompt | 0 |
| `CONSENT_NOMINATE` | 24 | pid, or 0 to revoke | the nominee's pidfd | holder of the nominate right; not itself | 0 |
| `CONSENT_RAISE` | 31 (shipping; `reserved` holds the kernel ticket), 25 in the host stand-in build | `consent_raise_req_t` | the asker's reply handle | holder of the agent right | task id, `consent_raise_extra_t` |
| `CONSENT_NEXT` | 26 | task id to look after | | the nominated prompt | 0 and `consent_next_extra_t`; 1: none waits |
| `CONSENT_POLL` | 27 | task id | | the card's raiser | 0, `consent_poll_extra_t` |
| `CONSENT_DONE` | 28 | `consent_done_req_t` | | the card's raiser | 0 |
| `SESSION_UPDATE` | 29 | `agentd_session_update_t` | the leader's pidfd (when active) | holder of the session right | 0 |
| `CONSENT_BEGIN` | 30 | `consent_begin_req_t` | the asker's reply handle | the card's raiser | 0, `consent_begin_extra_t` |

Statuses: -13 not allowed, or unknown card (the same answer, so ids are no oracle); -22
malformed, or not possible in the card's state; -6 no live session of the asker's; -19 no live
prompt; -16 the user already has a waiting card; -28 four cards wait; -11 the user's rate, or a
record could not be written (try again); -5 the ticket; -110 the deadline passed; -114 already
claimed or finished; -125 the approval no longer stands.

**The card** (`consent_card.h`, unchanged): at most 224 printable bytes, 8 lines, 76 columns.
A structured card is exactly

```text
WAYOS-CONSENT/1
Risk: MUTATE | SYSTEM | DESTRUCT
Verb: <a-z 0-9 . _, at most 32, with a dot>
Args: <1 to 52 printable bytes>
Reason: <1 to 52 printable bytes>
```

Nothing is ever shortened to fit: an action that cannot be shown whole is refused. Any other
single printable line is a legacy card (one-step approval); a line that resembles the magic
and is not it is malformed, and the prompt rejects it.

**States and bounds** (`agentd_consent_fsm.h`, unchanged):

```text
WAITING --prompt approves--> APPROVED --BEGIN by raiser, asker waiting--> RUNNING
WAITING --deny | deadline | a bound process gone--> DENIED | EXPIRED | WITHDRAWN
APPROVED --a bound process gone | 60 s unclaimed--> WITHDRAWN | ABANDONED
RUNNING --DONE from the raiser--> DONE_OK | DONE_FAIL
RUNNING --runner dead 60 s after the claim--> DONE_FAIL (runner lost, effect unknown)
RUNNING --120 s after the claim--> DONE_FAIL (run expired, effect unknown)
```

| Limit | Value |
|---|---|
| Waiting cards per user / in all | 1 / 4 |
| Cards per user per minute, across logins | 3 |
| Longest wait for a decision | 120 s (a longer request is cut to it) |
| Approval unclaimed | abandoned after 60 s |
| Finished card kept | 60 s, then forgotten |

- A waiting or approved card is bound to its asker, the nominated prompt and the session
  (leader, uid, serial). When any of them goes, it is withdrawn. A RUNNING card is never
  withdrawn: its action may have happened.
- **Record before transition.** Every change's audit record is written first; if the record
  is refused the change is not made. A card whose withdrawal, expiry or abandonment is due but
  unrecorded is frozen: it takes no approval, denial or claim, and the decision that was due
  is applied before anything else. Results already made are kept in order and written later;
  refusals are budgeted (25 per 10 s) and counted in one `agentd.audit.unrecorded` record
  beyond that (`consent_audit.h`, unchanged).
- **The claim.** BEGIN moves APPROVED to RUNNING in one message, only for the card's raiser,
  its correlation, and an attached handle that the kernel reports as a live call from the
  bound asker (that process and uid). Anything else is refused and claims nothing; a second
  BEGIN is -114. DONE is accepted once; its repeat is acknowledged; a different one is -114.
- The plane sweeps before every message and at least once a second.

Records, all under category 2: `agentd.consent.raise` (its number is the correlation),
`.offered`, `.approve` and `.approve.result`, `.deny` and `.deny.result`, `.begin`,
`.begin.result` (only when the ticket refused the redeem), `.begin.refused`, `.done`,
`.done.late`, `.done.refused`, `.expire`, `.withdraw`, `.abandon`, `.run.overdue`, `.run.lost`,
`.run.expired`, `.task.result`, `.nominate`, `.revoke`, `.deny.unauthorized`, `.deny.identity`,
and `agentd.capability.deny.unauthorized`.

**The prompt's rules** (`prompt_rules.h`), separate from any presentation:

- a malformed structured card is rejected and never shown;
- deny is always available;
- approve is refused until 600 ms after the card was shown;
- a SYSTEM or DESTRUCT card is approved only with the verb's noun typed (`restart` for
  `service.restart`);
- an approval is sent only for the card still on offer.

A presenter supplies four functions (next card, approve, deny, clock) and calls
`prompt_open`, `prompt_deny`, `prompt_approve`, `prompt_tick`. The terminal presenter maps an
empty line to deny, `approve` to approve and `approve <noun>` to approve with the noun;
anything typed while no card is up is thrown away; with its input closed it leaves, and the
plane withdraws what was waiting for it.

## 5. The action gate protocol

`services/gate/wayagent.h`. Requests and replies start with the old 16-byte header (version,
type, request id, flags, reserved). The version is 2 as shipped (`services/kernel.mk`): DISPATCH
carries the requester's consent ticket in `_pad[0]` (0 when it has none) and CONSENT_POLL adds the
kernel's 16-byte token. The host stand-in build (`WAY_STANDIN_WIRE`) speaks version 1, without
either; a frame of the other version is refused as a version mismatch (`docs/interfaces/way-w1.md`). The low four bits of a request's flags are the risk budget
its caller allows (0 observe only ... 3 destructive). **Every reply is one 240-byte frame**;
output longer than its 79 inline bytes follows the frame in the same message.

| Request | No. | Frame | Reply |
|---|---|---|---|
| `PING` | 0x10 | header | header |
| `LIST_VERBS` | 0x11 | header; `reserved` = start index | six names and risk classes per page |
| `DISPATCH` | 0x12 | 240 bytes: verb[32], arg[160], arg_len; version 2: ticket in `_pad[0]` | `wayagent_dispatch_resp_t` |
| `CONSENT_POLL` | 0x1A | header, task id, correlation; version 2: the 16-byte token | `wayagent_dispatch_resp_t` |
| 0x13 to 0x19, 0x1F | | runbooks, tools, natural language, reload, shutdown | `BAD_REQUEST`: not carried |

Reply flags: `CONSENT_ASKED` (bit 24: a card was raised; `consent.task_id` and `audit_seq`
name it, and status 0 means waiting, not done), `CONSENT_WAITING` (25), `OUTPUT_FOLLOWS` (26:
`output_len` bytes follow the frame), `CUT_LENGTH` (16: the output met the 3072-byte bound).
Statuses are the old `WAYAGENT_ERR_*` numbers.

**The gate's order** (`wayagent_execute_verb`, the one place a handler is run):

| | Check | Refusal |
|---|---|---|
| 1 | The owner's setup file has no line `agents=disabled` (read at every verb) | -14 |
| 2 | The verb is registered | -2 |
| 3 | Its row opts in to the gate's authority and has a handler | -3 |
| 4 | The gate's own rights resolve and cover the row's | -3 |
| 5 | The caller's risk budget covers the verb | -5 |
| 6 | The requester rules (below) | -4 |
| 7 | Policy for the row's domain | -4, or -5 "requires approval" |
| 8 | Consent: a request that needs a card stops here and the card is raised | |
| 9 | An OBSERVE verb's record is written (`wayagent.observe.skip`) | -8 |
| 10 | The handler runs | |

Every outcome leaves a `wayagent.authority` record with the requester, the gate's rights, the
row's and the status; every request leaves a `verb.dispatch` record. The direct responder
answers an unknown verb (-2) before step 1, as the old one did.

**Requester rules.** The requester is the kernel's word about the connection, asked again
while the request is in hand; one that has hung up borrows nothing. An OBSERVE verb runs for
anyone, on objects the requester could have read itself. `service.restart` never runs outside
an approved card's claim, for anyone, root included. Inside a claim the verb and the argument
must equal the card's byte for byte and the requester must be the card's asker (process and
uid). Any other effect for an ordinary requester is refused.

**A verb that needs consent** (`service.restart` for everyone; any MUTATE or DESTRUCT verb for
everyone but root):

1. `DISPATCH`: all checks run without the handler; the gate raises a card through the plane
   with the requester's reply handle attached, and answers `CONSENT_ASKED`.
2. The requester polls with `CONSENT_POLL` every 500 ms, from the same process. A poll from any
   other process is refused (-4) and collects nothing.
3. On an approved card the gate claims it (`CONSENT_BEGIN`, with the poll's reply handle),
   runs the verb through all the checks again, and reports `CONSENT_DONE`, resending it with
   backoff until the plane acknowledges. The action cannot run twice: the slot is marked
   before the handler and the plane refuses a second claim.
4. The outcome is told to the requester: 0, -11 denied, -7 expired, -13 withdrawn or
   unclaimable, or the action's own failure. Later polls repeat it.

A requester that stops polling loses nothing but the answer: the gate settles the card after
5 s of silence once the plane has decided it. One unfinished card per user at the gate (-12).
`wayagent --consent-wait-ms N` asks the plane for a shorter wait than 120 s.

**The registry** (`verb_registry.c`): the old rows, risk classes and policy domains.

| Verb | Risk | Budget | Carried |
|---|---|---|---|
| `fs.read`, `fs.list`, `fs.stat` | OBSERVE | 0 | yes |
| `proc.list` (a count), `sys.uptime`, `sys.meminfo` | OBSERVE | 0 | yes |
| `service.restart` | SYSTEM | 2 | yes, through the executor |
| `fs.write`, `fs.mkdir`, `llm.chat` | MUTATE | 1 | row only: refuses (-3) |
| `proc.kill` | DESTRUCT | 3 | row only |
| `log.read`, `kstats.read`, `pkg.list`, `audit.read` | OBSERVE | 0 | row only |

## 6. What changed from the old behaviour, and why

| Change | Reason |
|---|---|
| Processes are compared by `proc`, held by descriptor, and named to the plane by attached descriptors; the old port-number fields are reserved and must be 0 | Linux reuses pids, and a number in a message is a claim, not a fact |
| The prompt is nominated by a holder of the nominate right (was: pid 1) and a session announced by a holder of the session right (was: effective uid 0); a refused announcement now leaves a record | Position in the old system; a right here |
| The nominator cannot nominate itself (was: pid 1 cannot be the prompt) | The same rule, without a pid |
| A card's kernel task became a ticket; the claim redeems it, and a refused redeem leaves `agentd.consent.begin.result` | The kernel's token is to be the last word on single use |
| The task verbs reach only consent cards; `TASK_QUERY` is not served and the prompt no longer re-reads the task after approving | The old agent and task planes are not carried |
| `service.restart` is asked for by `DISPATCH` and needs a risk budget of 2 as well as the card; it calls an executor instead of writing a request file for init | The natural-language route that raised its card is not carried; the old budget override existed only on that route |
| Every gate reply is 240 bytes; long output follows the frame; `output_file` is reserved | The old kernel's 256-byte message forced spill files |
| `audit_seq` in a dispatch reply is the record's sequence number on the chain (was: a counter of the daemon's own) | One sequence to look things up in |
| OBSERVE verbs write their record but post no desktop notification | No notification service yet |
| `fs.read` and `fs.list` refuse anything but regular files and directories; `fs.list` separates names with a newline; `fs.stat` prints `size=N type=T`; `sys.meminfo` adds `available`; paths may be 160 bytes | Linux paths can name devices and FIFOs, and names have spaces; the 63-byte cap was a local buffer |
| The wait a card is raised with is the gate's option (was: always 120 s) | A deployment choice; the plane's bound still holds |
| Clocks are `CLOCK_BOOTTIME` | Deadlines must pass while suspended |
| The self-tests that ran inside the old daemons at start are tests here | No test code ships in the product |
| The prompt is a terminal program: lines for clicks, typed-ahead input discarded | Presentation only; the rules are the old ones |

## 7. Deliberately not carried

| Not carried | Why |
|---|---|
| The 256-byte message, and with it the 80-byte reply output, spill files under `/tmp`, answer files and the reply padded to 256 bytes | Limits of the old kernel's IPC, not of the protocols |
| The kernel's cap of 100 audit records per process per 10 s | The stand-in has no cap. The policy that copes with a refusing emitter is carried whole; its two budgets (25 and 25) were sized for that cap and wait for the chain's own rule |
| Refusing every card while any container exists | It was a census of the old kernel's containers, standing in for "which container is the asker in". Linux has no such census; see section 8 |
| Agent registration, the task journal, broker execution and tool profiles of the old `agentd`; the per-instance supervisor agent | Not the consent plane. The ticket seam replaces the one use the plane made of tasks |
| The 16-entry notification queue and the batching that spared it | No notifications yet |
| The requester rules of `fs.write`, `fs.mkdir` and `proc.kill`; the root exemption of `llm.chat` | Their handlers are not carried; the rows refuse |
| `RELOAD` and `SHUTDOWN` requests | Nothing to reload; the services stop on `SIGTERM` |
| The development-only holds and DONE-failure injection inside the gate | Test code inside the product |
| The daemon's own proactive goals | They ran through the planner |
| The old tracker's item numbers in comments and log lines | They name a process that was left behind, not a mechanism |

**Left out for now, and where each attaches:**

- *Planner and natural-language route*: request `DISPATCH_NL` (0x19) in `wayagent_serve`; they
  must reach handlers only through `wayagent_execute_verb` with entry `WA_VERB_ENTRY_NL` or
  `_PLANNER`, and `wa_deputy_route` needs their rules before it lets them past.
- *Runbooks and tools*: requests 0x13 to 0x18; a chain's later cards are raised with
  `wa_consent_raise_registry`, whose entry check admits only `DIRECT` today.
- *Provider broker*: the `llm.chat` row (now refusing) and a handler that calls the broker's
  endpoint with `way_call`; the `ai=disabled` setup answer is already honoured by the gate.
- *Triggers*: a client of the `wayagent` endpoint.
- *The shell's `ai` command and the Ask Bar*: clients of `DISPATCH` and `CONSENT_POLL`, as
  `wayagent-cli` is; they must poll from the process that asked.
- *A graphical prompt*: a second presenter over `prompt_rules.h`.
- *The session supervisor*: the two messages `way-session` sends.
- *Notifications*: beside the `wayagent.observe.skip` record.

## 8. What the kernel units must provide

**Principal and rights (`/dev/way`, exists).** `way_rights_of(pidfd)` maps onto
`WAY_IOC_PEER`. Open points for whoever writes that implementation:

- The module's rights are a ceiling every task holds until an ancestor drops it; the stand-in
  gives a process nothing unless told. The plane's three checks mean something only once the
  session start drops the rights from everything that must not hold them.
- A mapping is needed. Raising a card (`WAY_SVC_RIGHT_AGENT`) looks like
  `WAY_RIGHT_CONSENT_PRESENT`, and the claim like `WAY_RIGHT_CONSENT_REDEEM`. Announcing a
  session and nominating the prompt have no bit in the module yet. The gate's checks of its
  own `FS`, `PROCESS`, `AI` and `IPC` classes have no counterpart: either bits are added or
  those checks become the confinement the supervisor sets up.
- In the shipped kernel build the peer's user comes from the kernel: `WAY_IOC_PEER` on the
  peer's pidfd answers with the principal, and the services use its `acts_for`; the socket
  credential still supplies the pid and gid. `SO_PEERCRED`'s effective uid is the stub
  build's answer, used by the host tests. The gate does not ask whether the requester is an
  agent: the same rule applies to every requester, and whether a consent card is shown
  depends on the action's risk class and on the asker's uid (read-only actions never show
  one; system-level and destructive actions always do; actions that change things show one
  only for an asker who is not root).
- `way_peer_may_read(peer, fd)`: "may this principal read this open file" has no kernel
  answer today. The kernel build fails closed; the mode-bit approximation exists only in
  the stub build used by host tests.
- `way_policy_check(domain, risk)` needs a policy the module keeps or enforces.
- Containers: a peer from another user namespace shows the overflow uid here. The principal's
  `acts_for` in the caller's namespace is what should bind a card to a user.

**Consent tickets and tokens.** What `way_ticket.h` calls, enforced by the kernel: a ticket
that binds verb, a hash of the argument text, the requester (by process descriptor) and an
expiry; approval that mints a token; a redeem that succeeds once, for that verb and hash; ids
greater than zero, rising, 32 bits (or the wire's task id is widened). The stand-in passes the
requester only at creation; if the kernel is to check who approves and who redeems, those two
calls gain a descriptor. For "no action without a redeemed token" to be the kernel's rule and
not the gate's, the executor's operation must itself be one the kernel ties to the token.

**The audit chain.** An emit that returns the record's own sequence number, greater than zero
and never repeated (32 bits, or the wire's correlation is widened), that stamps the emitter
itself, and that refuses with an errno when it cannot write. Keys of 63 and values of 159
bytes are what the services send. Its admission rule decides the two budgets in
`consent_audit.h`.

**From Linux itself:** `SO_PEERPIDFD` (6.5) and pidfs (6.9). The base kernel has both.

**Confinement the consent rules assume and nothing here provides:** an agent must not be able
to type into the prompt's terminal or window, start a prompt or a session of its own with the
rights to be believed, or reach into the services' processes. The directory of the endpoints
must be writable only by the services.

## 9. Tests

`sh tests/way-services/run.sh [plain] [san] [unit] [sNN...]` builds with `-Wall -Wextra
-Werror` and runs, in each build:

- **Unit programs** (`unit/`): the state machine's tables; the card format; the audit policy;
  the prompt's rules against a plane the test plays; the consent plane with the clock, the
  processes, the rights, the audit emitter and the ticket all played by the test (several
  users at once, a stopped clock, a record refused at a chosen moment); the shim over real
  sockets (identity, one reply, the bound, forged handles); the rights stand-in.
- **Scenarios** (`scenarios.sh`): the real programs in a private directory, with
  `service.restart` given an executor that only writes down what it was asked.

| | Scenario |
|---|---|
| s01 | Restart: asked, card raised, approved (early, noun-less and wrong-noun approvals refused), claimed, executed once, done; replays refused |
| s02 | Enter denies; nothing runs |
| s03 | An unanswered card expires and cannot be approved late |
| s04 | The claim at the plane: another process's handle, a forged handle, no handle, a wrong correlation refused; a replayed claim and a different DONE refused |
| s05 | An approval collected by another process than the requester is refused |
| s06 | The requester dies: the card is withdrawn, and the user can ask again |
| s07 | A second card for the same user is refused while one waits, at the gate and at the plane |
| s08 | A prompt that was not nominated sees and decides nothing |
| s09 | OBSERVE verbs need no card and leave a record before they run |
| s10 | The gate's order of checks |
| s11 | An approved action that fails is a recorded failure |
| s12 | The session ends: the waiting card is withdrawn |
| s13 | The consent plane is replaced under a waiting card: the requester is told, nothing runs |

A sanitizer report in any process ends it with status 97, and a scenario fails when a service
ends with a status other than 0. On a very busy machine s01 skips its early-approval step with
a note, because it cannot reach the prompt inside the 600 ms; the unit test of the rule has no
such limit.
