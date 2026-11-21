# W1: services joined to the governance kernel

The real backend is built with `make -C services BACKEND=kernel`. The default build still
links stand-ins and `sh tests/way-services/run.sh` still exercises those. The real backend
never falls back to environment rights, file audit records, or in-memory tokens. Missing
devices, unsupported Landlock, or missing rights stop startup or refuse the request.

Kernel branch: `main`. This unit's changes record rejected
Way-device authority checks and raw writes to the audit device. No new rights were needed.
The normal kernel contains no test code.

## Request, presentation and execution

1. The requesting process issues `service.restart`, risk SYSTEM, and one printable argument
   on `/dev/way-consent`. It keeps that issuing descriptor open until its outcome. The
   kernel stamps its principal and process identity; neither the gate nor plane impersonates
   a requester.
2. The gate authenticates the connection using `SO_PEERPIDFD` and `WAY_IOC_PEER`. The user
   binding is the principal's `acts_for`, not a message field or the peer's effective uid.
   It sends the ticket number, formatted card and accepted requester connection to the plane.
3. The plane checks READ's requester principal, pidfs identity, user, flags, and complete
   immutable request against that authenticated connection and the card. A ticket for another
   requester, risk, verb or argument is refused. Legacy unstructured cards cannot authorize
   actions in the real backend. SHOW is recorded when the nominated presenter fetches the
   card. The existing prompt rules enforce the 600 ms arming delay and typed `restart` noun.
   ANSWER carries the nominated prompt's pidfd; both relay and presenter hold PRESENT.
4. The original process POLLs its kernel ticket and sends the opaque 16-byte token with its
   gate poll. The plane's existing BEGIN protocol checks session, nomination, correlation,
   requester liveness and approval, then claims the card. This is the session veto; it does
   not spend the kernel token.
5. The gate's executor rebuilds the canonical request from its saved, registry-checked
   action, computes SHA-256, and REDEEMs with the live request connection's pidfd. Only return
   zero arms its exact-service, one-use execution state. A failed, replayed or indeterminate
   redemption never calls systemd. The only installed target is `way-w1-harmless.service`.
   The executor clears its authorization before fork and uses fixed `systemctl` arguments;
   it never invokes a shell. The helper drops all Way rights before exec.
6. The plane's DONE and gate's execution outcome are kernel USER records. Consent's own
   transitions are the native kernel records. A repeated gate poll returns the saved outcome;
   it cannot run the action again.

`compat/way_kernel.h` names the real calls. `way_ticket_kernel.c` implements the device
adapter and canonical hash. The services remain C because this joins the carried C services;
the existing kernel ticket state machine remains Rust.

### Wire bounds and failure behavior

The real gate uses protocol version 2; the host stand-in retains version 1. DISPATCH stays
240 bytes and uses `_pad[0]` for the requester-issued ticket. Its consent POLL adds 16 token
bytes. The real plane's RAISE is message 31, with the formerly reserved field holding the
kernel ticket. The stand-in retains message 25 with that field zero. Mixed binaries fail
closed. The interface headers (`wayagent.h`, `agentd_consent.h`) give the real numbers by default;
only the stand-in build defines `WAY_STANDIN_WIRE` for the old ones (`docs/LICENSING.md`). Other plane messages and fixed-size replies retain their layouts.

Consent uses one exact argument of 1–52 printable bytes. Larger arguments are rejected,
never truncated or silently split. The restart registry already limits its service name to
20 characters. Ticket ids remain u32 on the wire, but the old signed-positive reply admits
only ids through `INT32_MAX`; the client closes and refuses a larger issued id. Audit
correlations similarly refuse sequences beyond `INT32_MAX`. Widening these is future protocol
work, not wrapping to a reused identity.

The canonical hash is exactly the kernel ABI: little-endian u16 verb length, verb bytes,
u8 registry risk, u16 argument count, then u16 length and bytes per argument. The executor
does not accept a hash or risk supplied by the requester.

A zero-token poll that races an approval returns WAITING, allowing the requester to poll its
kernel ticket again. If a claim succeeds and redemption or execution fails, the action is
finished as failed rather than retried. The kernel may consume an approval even when its
output copy fails; the executor acts only on a successful ioctl.

## Rights and session setup

`services/systemd/way-w1-*.service` are installed into the throwaway guest by the payload.
`way-launch` closes descriptors above stderr, shrinks rights, checks the resulting mask,
and execs. The masks below are kernel rights, not the older service capability numbers.

| Process | Rights | Reason |
|---|---|---|
| consent plane | PRESENT, AUDIT_WRITE (`0x120`) | inspect tickets, relay the nominated prompt, record the FSM |
| action gate / executor | REDEEM, AUDIT_WRITE (`0x140`) | redeem for authenticated peers, record actions |
| session supervisor | POLICY_ADMIN (`0x200`) | announce the session and nominate its prompt |
| nominated prompt | PRESENT (`0x20`) | independently checked presenter authority |
| agent | ISSUE (`0x10`), AGENT flag | request its own consent, never approve or redeem |
| quota observer | AUDIT_WRITE (`0x100`) | report observed cgroup counters on exit |
| verifier | AUDIT_READ (`0x80`) | re-walk the chain and check the guest TPM |
| ordinary children / harmless target / systemctl helper | none | no consent or audit authority |

The session supervisor initially retains PRESENT only to pass it to its child; immediately
after fork it drops to POLICY_ADMIN, while its child drops to PRESENT. POLICY_ADMIN maps to
both session announcement and prompt nomination: both facts define the trusted session's
policy. Keeping those decisions in one supervisor needs no independent kernel bits.

REDEEM maps to the old gate's AGENT and FS classes only for this reviewed executor. It grants
no arbitrary file proxy: the installed real policy permits `fs.mutate` at SYSTEM risk (the
restart row) and read-only system telemetry. Other domains are denied, and
`way_peer_may_read` fails closed. Linux supplies no query that proves a peer's complete
Landlock and other access restrictions permit a descriptor opened by a broker.

These units define a trusted session subtree. PID 1, the distribution's root services and
the test controller remain trusted; this is not a retrofit that strips all rights from every
distribution process. Every program launched as ordinary or agent through this launcher
loses the other consent and audit rights. Setting `WAY_STUB_RIGHTS` cannot restore them.
The runtime directory is root-owned and not writable by agents; the plane socket is private.
The gate socket is the only service socket exposed to an agent.

## Agent confinement and resource records

`way-agent-run UNIT PROGRAM ...` runs only in the guest. It creates a transient systemd unit
with 48 MiB MemoryMax, no swap, TasksMax 12, CPUQuota 20%, a 30 second lifetime, no new
privileges, AF_UNIX only, and restrictions on namespaces and kernel/control-group settings.
`way-launch agent` switches to uid/gid 61111 without supplementary groups, mints a fresh
agent principal with ISSUE, then applies Landlock before exec. It requires ABI 10 and refuses
an older ABI. Its rules allow:

- read/execute of the installed static binaries;
- read-only `/proc` (Way still mediates cross-principal tracing);
- access to the two Way devices, whose ioctls check rights on every call;
- pathname UNIX resolution of the exact gate socket.

All other file writes, device access and pathname sockets are denied. Abstract UNIX sockets
are scoped to the agent's Landlock domain. TCP and UDP are denied. The agent cannot reach
systemd or D-Bus, the plane, a prompt input source, desktop devices, or the TPM. It receives
no open authority descriptors from the launcher.

The shared confinement helper now requests `LANDLOCK_SCOPE_SIGNAL` for every
`way-launch agent`, including W1 agents and the desktop's agent probe. After
that change, `sh tests/way-w1/run.sh` and `sh tests/way-desktop/run.sh` were
rerun against the same kernel and passed in separate guest runs.

The unit's ExecStopPost runs `way-quota-record` with only AUDIT_WRITE. It reads the real
`memory.events` (`max`, `oom_kill`), `pids.events` (`max`) and `cpu.stat` (`nr_throttled`)
counters for its own unit and writes `wayagent.quota` to the kernel chain. These are
supervisor observations of kernel enforcement, not new native LSM hooks for each allocation
or fork. The record names the unit and counters; the header authenticates the observer.

## Audit additions

Services encode a 236-byte USER payload: little-endian u32 version=1, category and severity,
then zero-padded key[64] and value[160]. The kernel stamps actor, subject, sequence, time and
boot id. There is no service audit file in the real build.

The kernel adds `WAY_AUDIT_REFUSE_DEVICE` (`0x26`): eight payload bytes, little-endian u32
device (1 `/dev/way`, 2 consent) and u32 ioctl command (0 for raw write). `/dev/way` records
EPERM authority failures and rejects/records every raw write, including by trusted users.
Consent records EPERM/EACCES failures at its device boundary, including wrong-requester
refusals rejected before the ticket state machine. A ticket-level refusal can also have its
normal consent refusal record. Admission throttling never changes a refusal to success.

The payload starts `swtpm` behind the virtual TPM proxy **inside the guest**. The normal audit
worker anchors PCR 13. The existing independent verifier reads the complete retained chain,
recomputes hashes and anchor links, and compares the guest TPM register. The test requires
VERIFIED, complete history, no dropped records and all required success/refusal kinds.

## Reproduction

From the outer repository root, using the existing toolchain and prepared instance:

```sh
mkdir -p local/tmp/way-w1
export TMPDIR=$PWD/local/tmp/way-w1
export XDG_RUNTIME_DIR=/run/user/$(id -u)
export DBUS_SESSION_BUS_ADDRESS=unix:path=$XDG_RUNTIME_DIR/bus
export WL_KERNEL_SRC=$PWD/linux
export WL_KERNEL_OUT=$(sh tools/kernel-variant.sh instance)   # built from main when absent
sh tests/way-w1/run.sh
WL_SERVICE_TEST_ROOT=$PWD/local/tmp/way-w1 sh tests/way-services/run.sh
sh tests/way-w1/regressions.sh
```

`tests/way-w1/build.sh` stages binaries, units, the TPM emulator and `test.sh` under
`local/tmp/way-w1/payload`; `run.sh` uses `tools/instance/run-instance.sh` on that payload.
It never executes guest probes on the host. No package install or network download is needed.

The scenarios check exact service rights, real prompt input and changed systemd invocation
identity, repeated polls, rightless/forged audit attempts, socket/file confinement, task and
memory limits, observed CPU throttling, module/BPF/signal/trace refusal even for an agent
with root capabilities, the same operations by a trusted caller, unapproved/foreign/replayed
tokens, an executor called without redemption, and final chain integrity. The installed
production agent is unprivileged; the separate root-capability probe demonstrates the Way
LSM itself enforces those operations. All root operations run only inside the guest.

`regressions.sh` runs unchanged copies of `sh tests/way-lsm/run.sh normal`,
`sh tests/way-audit/run.sh notpm`, and `sh tests/way-consent/run.sh normal` in a private
fixture under `local/tmp/way-w1/`. Their fixed scratch and initramfs filenames therefore
cannot overwrite another unit's run. They use the same `WL_KERNEL_SRC` and `WL_KERNEL_OUT`.
The no-TPM audit suite correctly reports UNANCHORED while passing its 16 tests; W1's own
instance gate requires TPM VERIFIED.

Results include client and prompt logs, service journal, TPM log and full verifier dump under
the instance run's `results/` directory. The instance's root disk is discarded after each run.

## Remaining boundaries

- The graphical, isolated desktop presenter is not built here. The payload drives the real
  terminal prompt through a root-only FIFO. A future desktop must preserve nomination,
  input isolation and complete-card display.
- Linux does not attach a consent token to an arbitrary systemd or file operation. Its kernel
  enforces single-use redemption and confinement away from the service manager; the trusted
  executor joins these boundaries. Compromise of the gate, supervisor or distribution root
  is outside this agent threat model.
- The plane cannot withdraw a requester's kernel ticket. A session withdrawal vetoes BEGIN;
  closing the requester file or the kernel deadline ends the kernel ticket. A privileged
  executor must continue honoring the plane's veto. The adapter never impersonates WITHDRAW.
- Service principals currently share id 0 and uid 0, so they share an audit admission budget.
  Audit pressure fails closed for intents; recorded outcomes use the carried retry queues.
  Service-specific non-agent principals do not exist. A persistent audit collector was added
  after this unit (`services/auditlog/`, [way-auditlog.md](way-auditlog.md)).
- Audit records older than the kernel ring, remote TPM attestation, general broker file
  authorization, and wire widening are outside this gate. Existing audit limits still apply.

## Verified result

At this unit's kernel tip, now an ancestor of `main`, with the normal instance/W1 fragments (no test-only kernel
configuration), the instance gate passed twice, ending with `run-instance: PASS` and
`TPM VERIFIED`. The final run checked the same ticket, requester principal, pidfs identity,
user, risk, verb and canonical hash across ISSUE, SHOW, ANSWER and REDEEM. It recorded exactly
one gate execution. The quota worker observed a memory-limit event and OOM kill, a task-limit
event, and CPU throttling; the busy loop used 0.400 CPU seconds in 2.000 wall seconds.

| Command | Result |
|---|---|
| `sh tools/build-kernel.sh dev` with the fragments above | PASS |
| `make -C services BACKEND=kernel` | PASS, warnings treated as errors |
| `sh tests/way-w1/run.sh` | PASS, TPM VERIFIED, complete chain, no dropped records |
| `WL_SERVICE_TEST_ROOT=$PWD/local/tmp/way-w1 sh tests/way-services/run.sh` | PASS, all unit tests and 13 scenarios in both plain and sanitizer builds |
| `sh tests/way-lsm/run.sh normal` in the private regression fixture | PASS, 19 tests |
| `sh tests/way-audit/run.sh notpm` in that fixture | PASS, 16 tests; intentionally UNANCHORED |
| `sh tests/way-consent/run.sh normal` in that fixture | PASS, 8 tests |

Existing kernel files changed: `include/uapi/linux/way.h` names the refusal record;
`security/way/dev.c` records failed authority checks and rejects raw writes;
`security/way/consent/way_consent_main.rs` records early authority/identity rejections.

Existing outer files changed: `services/Makefile` selects the backend;
`compat/way_ipc.c` uses kernel `acts_for`; the three seam headers describe the two backends;
`consent/agentd_consent.h` and `consent/consent_plane.c` accept and validate requester tickets
and relay authenticated presentation; `gate/wayagent.h`, `gate/gate.c` and
`gate/wayagent_cli.c` carry requester tickets/tokens and gate the real executor;
`tools/way_session.c` divides supervisor/presenter rights;
`tests/way-services/run.sh` allows private scratch. These changes leave the default host
wire and stand-in behavior intact.
