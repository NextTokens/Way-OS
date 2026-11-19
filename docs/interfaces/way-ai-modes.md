# AI operating modes

Decision 8 makes the absence of a usable provider an explicit operating mode. It does not
remove the answer route, the agent gate, the consent path or the later local-model work.

## State and authority

The broker is the authority for answer state. It reads the bounded provider table at startup
and checks a credential on each request. With no selected provider, or a selected keyed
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

The installed `way-ai-setup` helper requires root. In an active local session, `wayuser` can
start it from any terminal through `pkexec` after authenticating with their own password
(`AUTH_SELF`); a direct root invocation also works. A second user or an agent principal does
not receive this grant: the rule explicitly refuses them. This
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
Every record includes the administrator identity, never the key, its length or a derivative.
The existing 160-byte audit value holds the bounded host, result and
actor UID; no kernel change is needed. Tests use only generated throwaway keys and a local
TLS stand-in server. Guest checks trace setup's descendant execs, inspect the journal and
audit chain, and scan files readable by a second user under `/etc`, `/var`, `/run` and `/tmp`.
No real provider is contacted in tests.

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

## Remaining release work

The owner's real-provider acceptance with the owner's real key, used only by the owner;
intent routing against the reference encoder and its vectors; and signed model packs
provisioned on an installed system remain required. So do the full provider implementation,
its tests and the local runtime from goal 4. This mode postpones none of them.
