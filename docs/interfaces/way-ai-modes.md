# AI operating modes

Decision 8 makes the absence of a usable provider an explicit operating mode. It does not
remove the answer route, the agent gate, the consent path or the later local-model work.

## State and authority

The broker is the authority for answer state. It reads the bounded provider table at startup
and checks the credential for a keyed provider request. With AI enabled, the default
route can answer the documented OS and kernel questions locally without a credential.
Those replies carry `[AI LOCAL FACT]`. The table below covers provider questions.
With no selected provider, or a selected keyed
provider whose credential is missing or unsafe, it returns `AI_NOT_CONFIGURED` without making
a network request. A selected provider with a usable credential is **configured**. A failed
connection, TLS check, HTTP response or provider authentication moves that request to
**configured but unavailable or refused**; this never falls back to the mock or erases the
configuration. The table is refreshed by a broker restart after an administrator's atomic
replacement. The service's status is obtained through the answer protocol, not a public key
status file. Any user allowed to ask can learn the state, provider name and fixed error cause;
only the broker can read the credential bytes. The setup record's `ai=disabled` still means
the owner switched AI off and takes precedence over every provider state.

| Surface | AI not configured | Configured and answering | Configured, unreachable or refused |
|---|---|---|---|
| `ai` question | `[AI ERROR] AI not configured. Set up a provider to ask questions.`; exit 3 | Each answer line is `[AI MODEL/UNVALIDATED]`; exit 0 | `[AI ERROR]` with a fixed transport, TLS or HTTP cause; exit 1 |
| Ask Bar question | The same labelled explanation, visible in the answer area | The same labelled model rows | The same labelled error; no provider body shown |
| Exact `ai restart way-w1-harmless` action | Still asks for a consent card, then executes only after one-use approval, if agents are enabled | Same | Same |
| Gate, triggers and runbooks | Model-dependent `llm.chat` has no handler and refuses. Exact verbs, observation tools, recorded triggers and reviewed runbook steps work under their existing rights, quotas and consent rules. No model output creates an action. | Same until an explicitly reviewed model-dependent handler is added | Same; no model fallback or automatic action |
| First boot | Says AI questions are unavailable until provider setup; agent automation is a separate choice | An already configured machine skips first boot; setup reports readiness | An already configured machine keeps its setup and reports the fixed provider failure when asked |

The broker checks configuration even for a direct socket caller. Explicitly naming `mock`
in a product has no special meaning and cannot produce an answer. Test builds alone compile
the deterministic mock. It is a test double with visible `[AI MOCK]` provenance, never a
provider. Product builds omit its object and reject a mock provenance response. The image
staging gate scans binaries and configuration for the mock signature and test credentials or
endpoints; the gate's negative fixture must fail. A product image cannot contain or enable
the test double.

## Bring your own key

The owner runs `way-ai-setup set`, `replace` or `remove` in a terminal of their desktop session.
That command is a small client of the **setup service** (below): the helper that changes the
provider runs outside the owner's session, and the client only hands it the terminal. A direct
invocation of the helper (`/usr/lib/way-image/way-ai-setup set|replace|remove`) still works from
a root context that already holds the audit authority (a payload or recovery shell started by the
system manager); from anywhere else it is refused, because its first record is refused. This
owner-password path means a process that convinces `wayuser` to authenticate could select an
endpoint and enter its own key; the audit records the selected endpoint host for review.
The tool offers set, replace and remove. Set asks for an HTTPS endpoint, model and key interactively; the
key is read without terminal echo and is never an argument or environment variable. A
fixed, documented chat JSON request and response path are used. The endpoint's exact host
is the allow-list entry. Setup rejects nonprintable or unsupported URL characters and has
the broker's own parser validate the staged provider file before activation. An exclusive
lock covers the whole operation, including the prompt; a waiting setup reports only that another
setup is in progress. After taking the lock, setup unlinks a crashed run's fixed staging
entry without following a symlink and removes the key named by that regular staged file, if
it is not the active key. Recovery first writes `provider.key.recover.intent`, then a
`provider.key.recover.outcome` value of `config-only`, `config-and-key`, an `-incomplete`
form of either, or `unchanged`. These records describe entry removal without naming the
credential. A crash before the staged provider file is written may leave an
unreferenced private key; successful activation or removal clears it. Setup writes each credential under a fresh private name, syncs it,
then atomically switches the provider file to the matching endpoint and key name. The old
broker keeps its old key name until restart, so it cannot send the new credential to the old
endpoint. After a successful restart, setup removes retired keys. Remove deletes the provider
file, syncs its directory, deletes managed credentials, then restarts the broker. A failed staging write leaves the
earlier pair active; after the provider-file rename the new pair is active, even if a later
restart or retired-key cleanup reports an error.

The active credential rests at `/etc/wayllm/keys/primary-<random id>`, in a directory owned by `way-ask`
and mode 0700, with the regular file owned by `way-ask` and mode 0600. The broker's
`way-ask` service principal alone reads it. The answer route runs as the separate
`way-ask-route` user, which can create its socket through the sticky runtime directory's group
permission but cannot replace the broker's socket or traverse the credential directory. The shell client, Ask Bar and
agent principals receive only the request result. A machine administrator with root
authority can replace it and, as with all local root secrets, can read it; an ordinary
second user can ask through the shared answer endpoint but cannot inspect or change the key
without administrator authentication. Per-user billing and keys remain later integrations.

The key is typed on a local TTY with echo disabled and its original terminal state is
restored on normal completion and read errors. On Linux x86_64, the prompt restores the TTY
for every catchable signal whose default action terminates or dumps the process: SIGHUP,
SIGINT, SIGQUIT, SIGILL, SIGTRAP, SIGABRT, SIGBUS, SIGFPE, SIGUSR1, SIGSEGV, SIGUSR2,
SIGPIPE, SIGALRM, SIGTERM, SIGSTKFLT, SIGXCPU, SIGXFSZ, SIGVTALRM, SIGPROF, SIGIO,
SIGPWR, SIGSYS and real-time signals 34 through 64. Synchronous faults restore the TTY and
then take their default action. SIGKILL cannot be caught; job-control stop signals do not
end the prompt and are outside this termination claim. Input uses one bounded buffer
which is zeroed before return. A terminating signal after the last input byte has been read
still aborts setup before a credential is staged. The credential reaches the provider only
in an HTTPS authorization header assembled in the broker worker's memory. The broker clears its own
temporary buffers; copies internal to the TLS/HTTP library are not under its direct control.
The broker neither prints request headers nor upstream bodies. Errors use fixed
messages; credentials never enter the protocol reply. Before either process reads a key,
setup and broker set `PR_SET_DUMPABLE=0`: the kernel then skips core collection even
when `core_pattern` pipes to a crash reporter. They also set `RLIMIT_CORE=0` as a
second line for file cores; that limit alone does not prevent a piped core. The
non-dumpable state also restricts other users' `/proc` inspection and ptrace access;
the guest exec witness observes setup and the validator it starts before either can read
the key. The host service test checks the environment passed at broker exec; the guest
also requires that a peer under the broker account cannot read its `/proc` environment.
Once a setup prompt appears, the host test first reads a dumpable same-user control's
environment and then requires the same-user read of setup's environment to be refused;
if that distinction cannot be observed on a host, the test fails. Guest root reads the
broker's actual environment and working directory. The host broker test cannot read
its non-dumpable `/proc/<pid>/cwd`, so it checks the known cwd inherited at `Popen`.
The broker worker forks without exec or credential changes and inherits its parent's
non-dumpable state while it holds the key; an independently faulted worker requires a
separate instrumented test build and is not part of the staged guest check. The guest
setup fault check temporarily installs a recording core pipe, proves it fires for a
dumpable same-account control despite `RLIMIT_CORE=0`, requires it not to fire for
setup, and restores the previous guest pattern in a `finally` block.
Setup and broker write no secret to logs, the journal, the audit chain
or crash reports. After the exclusive lock, `provider.key.prepare.intent` precedes
directory preparation and crash recovery; `provider.key.prepare.outcome` records `ready` or
`failed`. Recovery has its own intent and outcome. Preflight failures after the first intent
record an outcome if the audit chain accepts it. A failure before the installed-guest/root
check, valid operation, trusted test base or exclusive lock cannot be recorded safely: the
helper has no trusted, serialized audit context yet. If the audit chain itself refuses an
outcome after a mutation, the prior intent remains but userspace cannot force a second
record into the unavailable chain; setup reports the audit error. The audit chain records
`provider.key.<operation>.intent` before activation
and `provider.key.<operation>.outcome` with a `result` value. The distinct values are
`unchanged` for a failed stage whose temporary files were removed,
`stage-cleanup-incomplete` if either temporary removal or sync failed,
`invalid-endpoint` for a rejected URL, `activated` for a
successful set or replace, `active-unsynced`, `activated-restart-failed` or
`activated-cleanup-failed` for a post-rename error, `removed` for successful removal,
`partial-remove` or `removed-restart-failed` for removal errors, and `noop` for removal when
already unconfigured. A rejected URL records `host=invalid`; a pre-activation failure that
did not act on a host records `host=none`. Other records name the host selected or removed.
Every record includes the actor's uid, never the key, its length or a derivative: through
the service the uid of the bound requester (the owner), when run directly the caller's real uid;
never a request or environment field.
The existing 160-byte audit value holds the bounded host, result and
actor UID; no kernel change is needed. Tests use only generated throwaway keys and a local
TLS stand-in server. Guest checks trace setup's descendant execs, inspect the journal and
audit chain, and scan files readable by a second user under `/etc`, `/var`, `/run` and `/tmp`.
Automated tests contact only the local stand-in.

Threats: a second ordinary user is stopped by directory ownership and modes; a process
list reader is stopped by TTY input instead of argv or environment; a log or crash reader
is stopped by fixed diagnostics, no header dumps and disabled cores; a malicious provider
response is stopped by bounded JSON parsing and labelled unvalidated text; a configured
provider outside the selected host is stopped by the exact allow-list and TLS verification.
The configured provider receives the key and every question sent to it.
Root compromise, a compromised broker or a malicious administrator are outside this
credential boundary. TPM sealing and per-user keys are later work: the preview is a
replaceable QEMU guest with one system-wide administrator-selected provider, and does not
claim protection from root or offline disk access. Those limits must be stated with the
preview rather than hidden.

## The setup service

Why: Way rights are inherited and only ever removed, and the login PAM module leaves every
non-root session MINT and CONSENT_ISSUE only (`desktop/prompt/pam_way_rights.c`). A helper
elevated inside the session (formerly through `pkexec`) is root without the Way AUDIT_WRITE
right, so its first record, `provider.key.prepare.intent`, was refused and the owner could not
configure AI. The fix needs no kernel change: the work is done by a service that descends from
the system manager without that drop.

- `way-ai-setup.socket`: `/run/way-ai-setup.sock`, a sequential-packet socket, `root:wayuser`
  0660 (the owner's own group, made by first boot), started after first boot and only when the
  setup record exists. `Accept=yes`, up to 8 connections at once, no trigger limit that a burst of
  connections could trip into the failed state (a poll limit only pauses accepting).
- `way-ai-setup@.service`, one instance per connection: `way-launch monitor` (the Way right
  AUDIT_WRITE only; every inherited descriptor from 3 up closed), the connection on fd 0, the
  journal for its own fixed lines, root with the bounding set `CAP_CHOWN CAP_DAC_OVERRIDE
  CAP_FOWNER CAP_AUDIT_WRITE` (the broker's key folder is `way-ask`'s, 0700), no new privileges,
  no network (`PrivateNetwork`, `AF_UNIX` only), `ProtectSystem=strict` with only
  `/etc/wayllm/providers.d`, `/etc/wayllm/keys` and the lock folder `/run/way-ai-setup` writable,
  private `/tmp`, devices closed but `/dev/way`, 10 minutes, 64 MiB and 8 tasks at most.
- The polkit action `org.waylinux.ai-setup` (defaults no, no, `auth_self`) and
  `49-way-ai-setup.rules`: `wayuser` in a local and active session must give their own password
  (`AUTH_SELF`, never kept, so every request asks again); every other subject is refused with no
  prompt. `pkexec` is not installed (`docs/interfaces/way-image.md`).

One request, in order (`image/ai_setup_peer.c`, `image/ai_setup.rs` `serve`):
1. The connecting process is fixed by the socket's peer credentials and a process descriptor of
   it (`SO_PEERPIDFD`); its uid must be the owner's. The service then sends its greeting and
   reads exactly one request: the text `WAYAI1 set|replace|remove` and exactly one descriptor,
   with the sender's credentials and process descriptor attached by the kernel. The sender must
   be the connecting process itself (same process descriptor identity, pid and uid). Its Way
   principal, read from the kernel by that descriptor, must be no agent and act for that uid.
2. The descriptor must be a pseudo-terminal slave or virtual console that the requester owns,
   that is the requester's own controlling terminal (its device equals the `tty_nr` of the
   requester's `/proc` stat), with the requester in that terminal's foreground process group.
3. The service asks polkit (`pkcheck --process pid,start-time,uid --allow-user-interaction`)
   about that very process; only an answer of yes goes on. Before and after the dialog, before
   each prompt and just before the change, the service checks again that the same process is
   alive, has the same uid, principal, terminal and foreground, and is still connected.
4. Then, under the lock, the records and the change exactly as for a direct run (above): the
   prompts are written to and read from the passed terminal by the service itself, the key with
   echo off. The client never reads the terminal and sees no key byte; it receives one reply,
   a status and a fixed text.

What is refused **before any prompt** (no polkit dialog, no lock, no provider record): any user
other than the owner (the socket's mode refuses the connection; root, which can connect, is
refused by the uid check), an agent of any uid, a request sent by another process than the one
that connected (a handed-over connection), a request with no, two or several descriptors or any
other attachment, an unknown or longer request, a request that does not arrive within 5 s, a
descriptor that is a pipe, a file, a pseudo-terminal master, another terminal than the
requester's own, a serial line, a requester with no controlling terminal or not in its
foreground, and a requester that ends. polkit then refuses, again without a prompt, a subject
outside a local active session of `wayuser`. A wrong password in the dialog is refused by polkit
after its prompt. None of these writes a `provider.key.*` record; the service writes one fixed
line naming the request (operation, pid, uid) and the reason to the journal, never an input.
Whatever the outcome, a client whose extra messages (at most 64, none of them empty) were sent
before the reply can read that reply: before the service closes the connection it reads and
drops, without waiting, what the client sent after its request, since closing a Unix socket
with unread data has the kernel reset the connection in place of the reply. A client that sends
more than that, an empty message, or anything after the reply can still meet a reset instead.

Disconnection and crashes: if the requester exits, closes its connection, or its
terminal hangs up, or it leaves its terminal's foreground (checked every 200 ms during a prompt;
the client ignores Ctrl+Z), or a prompt is not answered within 2 minutes, before the rename, the service
restores the terminal, erases the key buffer and records `unchanged`; Ctrl+C reaches the
client (the terminal's foreground), whose exit has the same effect. After the rename the service
finishes and records the actual state. The client keeps the terminal's settings and restores them
if the service ends without an answer, so echo comes back also when the service is killed while
the key is hidden. A killed service can leave a staged entry or an intent without an outcome;
the next request recovers the staged entry under the lock and records the recovery. The lock is
released by the kernel when its holder dies. Each child the service starts (`pkcheck`, the
validator, `systemctl`) runs with no Way right, no capability and no new privileges.

Proof: `tests/way-ask/serve_test.py` (host, the contract's items 1 to 7 with their negative
controls; stand-ins for polkit and the socket activation are named there) and
`tests/way-ask/serve_mutations.py` (each guard removed, its check fails);
`tests/way-ask/guest_modes.py` (instance: the socket, the sandbox, the children, the kernel's
records) and the AI setup case of `tests/way-image/walk.py` (the image: the owner's dialog and
password, set, a cancelled replacement, removal, the refusals). What only a guest proves, and
the remaining limits, are in `docs/LIMITATIONS.md`.

## Remaining release work

The owner reported live OpenAI answers from both Ask Way and the terminal `ai` on
one engineering VM. Both surfaces labelled the replies `[AI MODEL/UNVALIDATED]`.
Goal 4 still includes the full provider implementation and its tests, the local
runtime, reference-checked intent routing and signed model packs on an installed
system. [Test scope and proposed work](../STATUS.md#what-the-live-provider-test-showed)
