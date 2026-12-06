# Agent actions, triggers and runbooks

`services/agentic/` carries W5's remaining action route and automation formats.
`services/ask/ai.c` and `services/gate/` have small additive changes; the answer
service, broker, kernel ABI and consent state machine are unchanged. The unit's kernel baseline
was `dc080d59b0c51e0e78331a1c64f09a4e57ecd172`, now an
ancestor of `main`; this unit added no kernel source or test code.

The formats and rate-window design originate in WayOS `a581659e`,
`userland/servers/wayloop/{loop,trigger}.c` and
`userland/servers/wayagent/{runbook,tool,verb_handlers}.c`. The exact text grammar
comes from WayOS2 `userland/ask/ask.c` on `userland/consent-unify`, commit
`ce2d61e8b2e4e63e6f941a1f1e9a41f5cbd03d0b`. New parsing and automation logic
is Rust using only its standard library; `platform.c` adapts the existing C
transport, audit and gate client. No dependency download is needed.

## Words and the desktop

The complete, case-sensitive grammar is `restart way-w1-harmless`, allowing
outer ASCII spaces. That is the existing executor's sole reviewed target.
Exactly one space separates the verb and argument. Names of other services,
questions mentioning a service, compounds, extra tokens and injected verbs
remain ordinary questions and can never turn a model answer into an action.
NUL/control characters, invalid UTF-8, Unicode direction/format controls and
requests exceeding 3072 bytes fail before dispatch. No prefix is executed.
Provider/model/token options still apply only to questions.
Without a configured provider, ordinary questions return the labelled `AI not configured`
mode and exit 3; they execute nothing. The exact restart grammar, observation tools,
triggers and reviewed runbook steps retain their existing rights and consent path.
The unimplemented `llm.chat` row still refuses, without invoking a model.

`ai` routes this exact command before calling the answer service. It `exec`s
`/usr/lib/way-agentic/way-action` with three separate arguments (`action`,
`service.restart`, the copied service name), never a shell command. An absolute
`WAY_ACTION_CLIENT` override selects a direct client in private tests or an
ISSUE-authorized deployment; setting it grants no rights. On the agentic image
`ai`'s wrapper sets no override, so this package's client is its only route. Every
other image's wrapper names the base client instead (`/usr/lib/way-image/way-action`,
[way-image](way-image.md)), and those images do not carry this package. Neither
route falls back to the other. The image check's rule R1
(`image/packages/check.py`, through `image/packages/action_route.py`) refuses an
image that does not have exactly its own route: on the agentic image, `ai`'s wrapper
byte for byte without a client name, this package's client with the bytes of the
commit the image's manifests name, mode 0755 and owner root (0:0), in folders that are
root's and that neither their group nor others may write, and no base client. The image's
kind is the builder's word (`--agentic`), which must agree with this package's
manifest on the disk; it is never taken from the wrapper.

The installed `way-action` wrapper accepts only that fixed argument vector and
asks systemd to start `way-agentic-restart.service`. Its polkit rule allows only
the image's configured owner, active locally, to start that one request unit.
The unit launches the existing W1 confined agent (ISSUE only, uid 61111,
Landlock, cgroup limits). The request and token belong to this agent, not to the
unprivileged shell process. Concurrent starts coalesce in systemd rather than
queueing unbounded requests. Failure/denial makes the unit and CLI fail; success
is reported only after the gate finishes. The transient request unit's failure
can remain visible in systemd until the next start/reset.

The installed GNOME Ask Bar already calls `ai`, so it uses this same route.
The image's isolated presenter freezes the desktop, shows the entire SYSTEM
card, requires the typed `restart` noun and the existing arming delay, and
returns to the desktop after a decision. The bridge cannot grant approval or
redeem a token. Existing single-seat mapping and prompt trust limits remain.

The optional old model planner is deliberately omitted. Its `STEP:` repair
transducer can drop controls or truncate model-authored arguments. Neither
model-produced steps, output substitution into later actions, nor synthesized
tools are admitted here. This enforces the brief's rule that a model never
supplies arguments the deterministic router did not parse.

## Registry disposition

All 15 names and risks remain in the registry. The original seven handlers
remain; this is the disposition of the other eight:

| Verb | Linux behavior |
|---|---|
| `kstats.read` | No argument; bounded aggregate CPU ticks, context switches, process starts, runnable and blocked counts from `/proc/stat`. Available under the real `sys.observe` policy. |
| `log.read` | One filename under `/var/log/`; no nested paths, traversal, NUL or final symlink. Returns a bounded tail, dropping a partial first line when possible. Uses the existing peer-read authorization seam. |
| `pkg.list` | No argument; bounded installed package names from the distribution's `/var/lib/dpkg/status`, with a cut flag. Uses the same peer-read seam. |
| `fs.write`, `fs.mkdir` | Explicit -3 refusal. Linux cannot reproduce the old kernel's requester filesystem authority by borrowing the gate's root credentials: another task's complete Landlock/LSM rules cannot be delegated this way. The old init restart-request directory is replaced by the reviewed systemd executor. No generic file mutation proxy ships. |
| `proc.kill` | Explicit -3 refusal. The old non-reused process number is not a Linux target identity. The existing string-only request cannot bind a held target pidfd across consent; no PID-only SIGKILL proxy ships. |
| `audit.read` | Explicit -3 refusal. The old agent-capability alias does not confer Linux AUDIT_READ. The dedicated `way-auditlog` reader/verifier is the supported interface; the gate does not borrow its authority. |
| `llm.chat` | Explicit -3 refusal at this legacy gate. The authenticated answer broker/`ai` already provides Linux chat with provenance, budgets and credentials. The old root-authority bypass is not applicable; no second privileged chat proxy ships. |

These are explicit unsupported authority semantics, not claims that Linux
cannot write files, kill processes or answer questions. The real W1 policy
continues refusing `fs.observe` (including log and package proxies): it cannot
prove the requester's full filesystem confinement permits a broker-opened
object. The host stand-in can test these handlers, but protects nothing. No
policy is loosened to make a demonstration succeed.

`gate.c` now requires the consent preflight/claim for every SYSTEM or DESTRUCT
verb, including root and autonomous entry attempts. Root is allowed to raise
such a card. The sole executable effect remains `service.restart`; its existing
canonical hash, same-requester ticket, plane veto, single-use redemption and
fixed systemd target are unchanged. New effect handlers would still need their
own reviewed token-bound executor; changing a registry row alone is insufficient.

## Runbook and tool interface

```
way-agentic action VERB ARG
way-agentic check DIR NAME [SERVICE=value]
way-agentic runbook DIR NAME [SERVICE=value]
way-agentic tool DIR NAME [SERVICE=value]
way-agentic loop DIR [--image-session]
way-agentic event KIND VALUE
way-agentic watch
```

`WAY_RUNTIME_DIR` identifies the gate and event socket directory. Direct action
clients require the rights their request needs. Runbook/loop processes drop to
exact ISSUE + AUDIT_WRITE (`0x110`), and refuse missing rights. No fallback to
stand-ins occurs in a kernel build.

Files use the old `key = value` format, with blank lines and whole-line `#`/`;`
comments. `name`, `risk_budget` and contiguous `step.1` through `step.N` describe
a runbook (`NAME.run`). A chain tool (`NAME.tool`) also admits `kind = chain`,
`input.SERVICE = service`, and `return = ${OUTPUT_N}` for the final step only.
The CLI prints each step's protocol result; the final step is the tool result.
Other return expressions, `llm`/`synth` kinds and prompts are refused. Nothing
interprets earlier output as another argument or invokes a shell.

A step is a registered verb followed by its literal argument. `${SERVICE}` may
replace a complete argument only, using the explicit `SERVICE=value` binding;
values have the service-name alphabet and 20-byte limit. It never replaces a
verb, a substring, a filename component or a previous output. All steps are
validated before any run begins. Each step is sent to the same gate and waits
for completion/consent before the next. A failure stops the chain.

Bounds: 4096 bytes/file, 255 bytes/line, 8 steps, 52 printable bytes/argument,
32 bytes/name. Unknown/duplicate fields, gaps in step numbers, overflow,
excess steps, unsafe files, missing bindings and steps above the declared risk
budget fail whole. Files must be regular, owned by their configured account,
not hardlinked, symlinked or group/world writable. Their immediate directory
must be a non-symlink directory not writable by group/others. The configured
root and its ancestors must be administrator-controlled; image deployment
uses `/etc/way-agentic`. Configurations are not accepted over IPC.

The image loop selects `--image-session`: its worker loads the root-owned book,
then drops Linux uid/gid to the dedicated 61112 system identity, mints an agent
with ISSUE/AUDIT_WRITE, and applies the same W1 Landlock rules as an interactive
agent, including signal scoping. A system-originated risky action cannot borrow
an active person's card;
it fails closed until that person explicitly requests the reviewed action.
The loop retains MINT only to create these workers and its systemd sandbox
blocks home directories and user runtime buses. Without this option, root-originated runbooks
bind to root's nominated session. They fail closed when no such session exists.

## Events and admission

Endpoint `way-events`, using the existing bounded SOCK_SEQPACKET shim:

```
WAYEVENT1 service.failed SERVICE
WAYEVENT1 memory.pressure high
WAYEVENT1 audit.refusal-burst high
```

Reply: native signed i32 status, 0 accepted, -13 unauthorized, -22 malformed,
-2 unmatched, -11 throttled, -74 rate state unavailable, -16 worker busy. A request has no claimed sender
field and accepts no descriptor attachments. A successful response means at least one matching run
was admitted, not that a runbook completed or consent was granted.

The receiver checks SO_PEERCRED uid 0 and queries the held SO_PEERPIDFD with
WAY_IOC_PEER: the sender must be non-agent and hold POLICY_ADMIN. A caller with
uid 0 but an agent principal is rejected. The kernel supplies both identities;
the daemon enforces this event-source policy. Trusted distribution root remains
an event authority, as it is already the service/session administrator. This
does not authenticate a root-authored event against a malicious root. Host
stand-ins use the service-right seam only for tests and offer no security.

Sources installed only inside guests/images:

- `way-agentic-failed@NAME.service`, attached with `OnFailure=` to a reviewed
  unit, sends `service.failed NAME`. The image attaches only the harmless target.
- `way-agentic watch` reads Linux `/proc/pressure/memory` every 250 ms and emits
  on a rising transition of `some avg10 >= 10.0`. It does not write PSI settings.
- That watcher reads native audit records through AUDIT_READ. Five native
  device/LSM refusals in ten seconds produce a rising refusal-burst event.
  USER payload text cannot spoof a native refusal. It starts at the current
  head, checks cursor continuity and fails visibly on overrun/read error.

The watcher holds AUDIT_READ + POLICY_ADMIN (`0x280`) and Linux
`CAP_AUDIT_READ` for the global chain; event-only helpers hold POLICY_ADMIN
(`0x200`). Neither may issue, present or redeem consent. The loop has
ISSUE/AUDIT_WRITE and cannot present or redeem. Its minted runbook workers use
Way AUDIT_WRITE for USER records without Linux audit capabilities. Units order
after the audit collector and the gate; the image's first-boot ordering is inherited through
those dependencies.

Triggers (`NAME.trigger`) contain `name`, `event`, `action_kind = runbook|tool`,
`action`, optional `payload_key = SERVICE`, optional `filter = *substring*`,
`risk_budget`, `max_invocations`, `window_seconds`, `cooldown_seconds`.
Only service events may bind SERVICE. The shipped minimum is one invocation
per window, with a window and cooldown of at least 60 seconds. A trigger file
may lengthen either time but may never raise `max_invocations` above one or
shorten a time below 60 seconds. Zero/unlimited limits are refused. Times are
bounded at 86400 seconds. At most 16 triggers and 128 directory entries
are loaded. Every referenced book is validated at startup; its budget cannot
exceed the trigger's. The worker also checks the retained admission ceiling
after loading its book, so a later file edit cannot increase it.

The rolling window counts all reservations, including denied or failed runs.
Exhaustion starts the cooldown; attempts during it do not extend it. Busy
admissions also consume a reservation. There is one worker per loop and no
unbounded queue. It is reaped before another starts, and stopped/reaped if the
loop exits.

`way-agentic state-init /etc/way-agentic` provisions the private rate file
once during guest/image installation. The running loop never recreates it.
The root-running loop owns `/var/lib/way-agentic/rates.v1` (0600) in a
root-owned 0700 directory. The file records each trigger's reservations and
cooldown start, the boot ID and a SHA-256 checksum. It is written to a new
0600 file, synced, renamed and directory-synced before an admission takes
effect. A stale temporary left by a crash is removed only after its type,
owner, mode and link count are checked. A missing, damaged, replaced or unsafe
file locks admission, returns -74 and emits
`wayloop.state.refused`; an explicit administrative repair is required. The
checksum detects damage, while directory and file ownership keep other
accounts from replacing a valid checksum. Root is the trusted administrator
already assumed by the event source and config model.

Within a boot, timestamps use `CLOCK_BOOTTIME`; wall-clock changes do not
affect the window or cooldown. On a different boot ID, any trigger with past
activity receives a fresh full cooldown before the listener opens. An unused
existing trigger remains unused; a newly named trigger receives a full cooldown
on startup, as it does on reload. This conservative rule does not need a trustworthy
wall clock and applies again after another reboot. A backwards monotonic
timestamp in the same boot locks admission.

`systemctl reload way-loop.service` sends SIGHUP. The loop reads the same
root-owned trigger directory, validates every referenced book and the shipped
rate minimums, then swaps the trigger set only after new names receive a
durable full cooldown. Existing names retain their reservations and cooldowns.
A failed reload keeps the old set and emits `wayloop.reload.refused`; success
emits `wayloop.reload`. Configurations are never accepted from event senders.

`wayloop.event`, `.event.refused`, `.event.invalid`, `.fire`, `.throttle`,
`.busy`, `.run.begin`, `.step.begin`, `.step.end`, `.run.end`, `.worker.end`
and `.start`, plus `.state.refused`, `.reload` and `.reload.refused`, are kernel USER records in the real build. Admission/step-start
records precede work; failed audit admission stops progress. Gate and native
consent records supply the actual effect/ticket transitions. Invalid local
text rejected by the ordinary CLI has no kernel USER record because that CLI
holds no AUDIT_WRITE. Local text rejection creates no action or runbook step.

## Reproduction and validation

From the repository root:

```sh
mkdir -p local/tmp/way-agentic
export TMPDIR=$PWD/local/tmp/way-agentic
export XDG_RUNTIME_DIR=/run/user/$(id -u)
export DBUS_SESSION_BUS_ADDRESS=unix:path=$XDG_RUNTIME_DIR/bus
export WL_KERNEL_SRC=$PWD/linux
export WL_KERNEL_OUT=$(sh tools/kernel-variant.sh instance)   # built from main when absent
sh tests/way-agentic/host.sh
sh tests/way-agentic/run.sh
sh tests/way-agentic/regressions.sh
sh tests/way-agentic/host-regressions.sh
sh tests/way-agentic/w1.sh
export WL_KERNEL_OUT=$(sh tools/kernel-variant.sh image)   # built from main when absent
sh services/agentic/image.sh
sh tests/way-agentic/image.sh
WL_SEATS_SCRATCH=$PWD/local/tmp/way-agentic/seats \
    sh tests/way-seats/run.sh "$PWD/local/build/way-agentic/image/way-agentic.qcow2"
```

The build scripts use only the existing toolchain. Host processes run as the
ordinary development user in private directories, with C ASan/UBSan in the
sanitizer build and safe Rust parsers. Guests use the real kernel backend.
All payloads contain `test.sh`. No host service, setting, module, BPF program,
TPM or package installation is used.

The private image recipe stages the image builder, appends this unit's guest
installation and manifests, and boots through the project instance runner.
When the builder supplies deterministic filesystem archives, this recipe
captures them after installing automation and applies the builder's UUID and
filesystem normalization before writing
`local/build/way-agentic/image/way-agentic.qcow2`. A small first-boot wrapper calls `tcdrain` before releasing the console: an
observed getty transition otherwise truncated the completion line mid-word.
This fixes the output race without relaxing the existing outside assertions.
The ordinary image recipe
remains unchanged; use this recipe to include automation. The image retains
all existing branding, boot, provider and isolated-prompt limitations.

Validation includes 142 checks in each plain/sanitizer host build; real
question/action separation, hostile requests, root consent, a systemd failure
and rate-limited runbook, unprivileged injection refusal, native refusal-burst
telemetry, and a complete TPM-verified chain in the instance. Existing LSM
19/19, audit notpm 16/16 (correctly UNANCHORED), consent 8/8 and W1 pass. Existing
host Rust suites/Clippy, all service units and 13 scenarios, and broker 53 cases
per build pass. Existing installed-image assertions run with private scratch
paths and a checked wait for the visibly armed graphical card, including first boot,
disabled settings and two-boot audit
persistence. A separate installed-image QMP test enters the action through the
actual GNOME Ask Bar and observes the isolated card, frozen desktop, successful
confined request, exactly one restart and TPM verification.

Development failures were fixed: C sanitizer runtime link order; a test racing
systemd's asynchronous service startup; and maintaining the existing refusal
message prefix for unchanged regression assertions. None is a skipped check.
The memory-pressure test churns real guest file cache under a bounded memory
cgroup, samples `some avg10` above 10.0 for longer than the 60-second window,
and checks one effect per rising epoch, throttling and a second effect after
pressure falls and rises again. Native refusal-burst and systemd event
production are also exercised. General service authorization,
more users/seats, model planning, target-pidfd consent and
safe delegation of arbitrary filesystem access remain outside this interface.

The path-neutral [validation record](../../tests/way-agentic/evidence/result.json)
includes the tested image digest. The isolated card of that run, captured by QMP after entering the
exact request in the installed Ask Bar, was a picture of an earlier build on the earlier base, from
before the private phrase; it left the tree by decision 14 ([DECISIONS.md](../DECISIONS.md)). The
[card of a later passing walk on the *Debian* image](../../tests/way-agentic/evidence/debian13/action-card.png)
(2026-11-26, main `514897f7`; [README](../../tests/way-agentic/evidence/README.md)) was captured the
same way and shows today's card: the walk's throwaway private phrase at the top and the advice
lines at the bottom ([way-sak.md](way-sak.md)).
The image's first-boot console drain is an additive package fix; the base image
unit can adopt the same `tcdrain` before releasing its terminal.

## Two-user image binding

The installed action wrapper selects only the caller’s own systemd request unit. Its confined agent is minted under the caller’s uid. The shipped system event loop retains its global event source, worker, root-owned runbooks and durable rate file; its runbook child is a separate confined system agent. See [way-seats.md](way-seats.md).

## Private automation for each account

An active local account in `way-prompt-desktop` can start, stop or reload only
`way-user-loop@ACCOUNT.service` for its own account through polkit. The account
uses `systemctl start way-user-loop@$(id -un).service`; an administrator can
enable that template instance to start again at boot. Reload uses the same
unit name with `systemctl reload`. The first start creates
`/etc/way-agentic/users/UID` with that account as owner, mode 0700,
and starter trigger and runbook files mode 0600. The user can edit or add
`NAME.trigger`, `NAME.run` and `NAME.tool` files there. Root can also write
them. Other users cannot enter the directory. Reload validates the complete
new set before it replaces the running set; an invalid file keeps the old
set. A newly named trigger starts with a full cooldown. The same 4096-byte
file limit, 16-trigger and 128-entry caps, one invocation per window,
60-second minimum window and cooldown, and risk ceilings apply to user files.
Symlinks, hardlinks, wrong owners, group/world-writable files, oversized
files and non-literal recursive steps are refused.

The root-owned supervisor reads and validates those user-owned files, holds
MINT only to create workers, and keeps each account's checksum-protected
rate file at `/var/lib/way-agentic/users/UID/rates.v1` in a root-owned 0700
directory. A missing or damaged file after first provisioning locks that
account's admissions with -74; it is never silently recreated. Each UID has
its own window and cooldown across daemon restart and reboot. A worker loads
its book, drops to its account UID and GID, mints an ISSUE + AUDIT_WRITE agent
whose kernel `acts_for` is that UID, then enters the existing Landlock file,
socket and signal boundary. It cannot read another user's config or files,
use the system agent's UID 61112 or show a card in another session. The
kernel consent plane binds a card to the worker's `acts_for` and the active
session UID; no matching session means refusal.

The root process parses the account's user-owned trigger and runbook files.
This is an intentional attack surface: the bounded Rust parser rejects
oversized, malformed and unsafe files before opening the event endpoint, and
an invalid reload leaves the previous configuration in force. Account startup
binds rate state to a root-owned marker in that account's home and a matching
root-owned marker beside the rates. Removing and recreating a home, even with
the same name and UID, does not carry the marker forward; old state then
fails closed until an administrator removes the obsolete private state and
configuration. Account removal should stop the template unit and remove
`/etc/way-agentic/users/UID` and `/var/lib/way-agentic/users/UID`; the
first-boot add-user rollback runs before either exists.

Each user loop has a separate `way-events` socket under
`/run/way-agentic/users/UID`. The directory is root-owned, and the socket
accepts a non-agent peer only when SO_PEERCRED UID and the kernel principal's
`acts_for` both match the loop's UID; root with POLICY_ADMIN may also send.
`way-user-failed@NAME.service` is a systemd **user** unit for
`OnFailure=` on that account's own user units. It calls `user-failed NAME`,
which checks the named unit's failed result in that account's user manager
before sending `service.failed NAME`. A user may
also invoke `way-agentic user-event UID KIND VALUE` directly; it can reach
only their own loop. The privileged watcher fans out a rising system memory
pressure signal to the active user loops, each with independent rate state.
It counts native audit refusals by the kernel-stamped subject UID and sends
each five-in-ten-seconds burst only to that UID. System service failures and
the aggregate system refusal burst remain on the root system loop only;
user-sent frames cannot enter it. Event acceptance still means reservation,
not completion or approval.

The user loop trusts `user-event` KIND and VALUE as statements by that
account, so a user can claim their own unit failures, memory pressure or
refusal bursts. The possible harm is limited to that account's agent, rights
and rate state. Only the system loop has verified event origins. The watcher
skips and logs unsafe user directories, prunes empty stale directories and
restarts within a bounded service limit if a genuine source error ends it.

The instance test `sh tests/way-agentic/run.sh` starts two account loops,
checks cross-user socket and file refusal, a card for the matching account
and none for the other, Landlock confinement, separate durable reservations
after both service restart and reboot, and a native refusal burst delivered
only to its kernel-stamped owner. Its final audit chain is TPM-verified.
