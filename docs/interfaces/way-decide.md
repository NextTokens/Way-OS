# The Way decision core

`CONFIG_WAY_DECIDE`, code in `drivers/way/decide/`, branch `main`.
`include/uapi/linux/way_decide.h` and `include/linux/way_decide.h` are authoritative.
The development fragment builds `way_decide.ko`, dependent on `way_engine.ko`.
This matches the development engine's module configuration without changing the
shared build scripts. Both can instead be built in for built-in clients. The
security module exports its availability and sequence-returning audit entry point
`EXPORT_SYMBOL_GPL`, without changing Way rights, policy, or audit semantics.

## Contract

A caller supplies an ordered candidate table, a nonempty rule-approved bit mask,
and its rule's answer in that mask. The decision core never invents eligibility,
and its result carries no process identity, action argument, or permission. A final
choice is always in the approved set, including on fallback. The call site still
enforces the operation's permissions and rechecks eligibility after this sleeping
call. User space can approve candidates for its own question; that does not
authorize a real kernel operation. These schemas are decision APIs, not hooks that
kill tasks, change scheduler policy, migrate memory or manipulate a compositor.

The four schemas initially have SHADOW authority and confidence threshold 1.
No model is bound at boot. An administrator holding MODEL_ADMIN loads an engine
file and binds it to a schema. Authority and threshold are schema policy set by
BIND rather than request fields. ADVISE can select a model answer; SHADOW records
it and returns the rule's answer. A failed binding preserves the old policy and
model. No benefit over the rule is claimed; production call sites should retain
shadow until they have evidence to change it.

## Device and structures

`/dev/way-decide`, mode 0666. Each ioctl checks the calling thread's current
credential, including on inherited/transferred descriptors and after rights
have been dropped. With the Way LSM disabled, loading the module fails with
ENODEV and no device remains registered.
DECIDE may survive a root-started transition to a non-root effective uid,
unless the launcher drops it. The PAM login hook drops it from ordinary login
sessions. CALL requires DECIDE; BIND requires MODEL_ADMIN and remains a root role.
Who therefore may hold DECIDE on an installed image: processes that root starts
at a non-root uid without a login session and without a launcher that drops it, the
distribution's own services with `User=` among them. Before 2026-11-18 (wave 13),
those processes kept their pre-transition right mask across the uid change; since
2026-11-18, the non-root uid transition intersects existing rights with the non-root
mask (`MINT`, `CONSENT_ISSUE`, `AUDIT_READ`, `AUDIT_WRITE`, `DECIDE`, and `MODEL_USE`,
value 413) without granting missing rights. A root-started process retains whichever
of its existing rights are in the non-root mask, without the four trusted-role rights;
if it started with the full mask and did not drop rights, the resulting mask is 413
and includes DECIDE. What bounds them here is this device's
own checks: the per-principal queue and quota, the fixed schemas, and audit records
for completed calls (required for success) and for missing-right refusals when the
audit limit permits (a call refused as malformed, with `EINVAL`, leaves no record).

Magic `0xBF`; native-endian fixed layouts with aligned u64 fields, no embedded
pointers. Rust's `MiscDevice` wires `compat_ptr_ioctl` by default; there is no
custom 32-bit compat ioctl handler and 32-bit compat callers are untested.

| Request | Number | Argument | Right |
|---|---:|---|---|
| `WAY_DECIDE_IOC_CALL` | `_IOWR(0xBF, 1, ...)` | `way_decide_call`, 584 bytes | DECIDE |
| `WAY_DECIDE_IOC_BIND` | `_IOW(0xBF, 2, ...)` | `way_decide_bind`, 24 bytes | MODEL_ADMIN |

`way_decide_call` is the 544-byte request followed by the 40-byte result.

| Request field | Type | Meaning |
|---|---|---|
| `deadline_ns` | aligned u64 | Absolute CLOCK_MONOTONIC nanoseconds, at most 5 seconds ahead; a past deadline gives rule fallback |
| `schema`, `version` | two u32 fields | Schema below, version 1 |
| `count`, `approved` | two u32 fields | 1..32 candidates, bits in complete table order; nonempty, no bits beyond count |
| `rule_choice`, `flags` | two u32 fields | Approved rule index; flags must be 0 |
| `state[32][4]` | i32 | Four integer fields per row; only count rows are read by inference |

The caller's identity is not supplied in the request. Arbitrary i32 feature values
are representable; meaningful scaling and membership in the candidate table
are the schema owner's responsibility. For placement, count must be exactly 3.

| Result field | Type | Meaning |
|---|---|---|
| `choice` | u32 | Final approved index, rule or model |
| `model_choice` | u32 | Diagnostic model proposal, possibly rejected; `0xffffffff` if absent or tied; not a permit |
| `reason` | u32 | Codes below |
| `authority` | u32 | Authority actually used: RULE=0 or ADVISE=1 |
| `confidence` | u32 | P16 score margin, 0..65535; zero without a proposal |
| `policy` | u32 | Schema authority: ADVISE=1 or SHADOW=2 |
| `audit_seq` | aligned u64 | This decision's record; nonzero on successful calls |
| `model_id` | aligned u64 | Sequence of the successful binding record; 0 if unbound |

Reason codes: MODEL=0, NO_MODEL=1, TIMEOUT=2, BUSY=3, FAILED=4,
ABSTAIN=5, OUTSIDE=6, SHADOWED=7, INTERRUPTED=8, AUDIT_FAILED=9.
On a tie the model explicitly abstains. Otherwise confidence is the top-two
score gap divided by the sum of their absolute values, scaled to 65535. Large
values are shifted down together before the bounded multiplication. A sole
candidate has confidence 65535. This margin is not a calibrated probability;
negative scores and `i64::MIN`/`i64::MAX` extremes are supported. Threshold equality passes.
Scores are compared over the complete table; an excluded winner causes fallback,
not a second search that silently changes the question.

`way_decide_bind` has six four-byte fields: schema, version, signed engine_fd,
authority, threshold (0..65535), reserved (0). `engine_fd=-1` unbinds and sets the
schema policy. Otherwise it must name a loaded `/dev/way-engine` with input
width 4 and output width 1. MODEL_USE is not needed for CALL: DECIDE permits
asking these bounded questions using an administrator-bound model; it does not
provide raw engine access. MODEL_ADMIN is checked independently for BIND.
Device access to `/dev/way-engine` follows its own rules (including
`CONFIG_WAY_STORE` checks when enabled; see [way-engine.md](way-engine.md)).

## Schemas and models

Indices refer to the caller's complete table; the result contains no PID,
surface ID or address. The caller retains the corresponding objects and rules.
Use the existing trained models in `models/small/`; hand-tuned equivalents work
too. The four schemas default to shadow and use integer engine inference.

| ID | Question | Four fields per row, in order | Model |
|---|---|---|---|
| 1 OOM | Victim hint among rule-eligible processes | thread count, class weight, resident pages, mappings | `oom-trained.waym` |
| 2 SCHED | Scheduler class to protect | ticks used, pending inference requests (for the inference class), number of classes minus index, class cap shifted right 6 | `sched-trained.waym` |
| 3 PLACEMENT | Memory placement step | rows 0/1/2 are raise/lower/hold, detailed below | `placement-trained.waym` |
| 4 FOCUS | Focus after a window closes | recent activity score, size score, interaction score, age score | `compositor-trained.waym` |

Placement rows: raise = [main-memory pressure, 100-VRAM pressure, VRAM preference,
100 if objective violated else 0]; lower = [VRAM pressure, 100-VRAM preference,
0, 0]; hold = [55, 0, 0, 0]. Approvals may exclude actions while preserving
these three indices. These are the old scorer's input conventions, not a claim
that shared GPU memory has been measured or implemented here.

## Queue, deadlines and failures

One synchronous FIFO with 32 reservations globally and 4 per caller. Agents
share quota by principal across threads, forks and file descriptors. Unminted
processes use their nonreused pidfs thread-group identity (`task_tgid(current)->ino`),
independent of pid namespaces. The caller's kernel stack owns its copied request while waiting.
Only the FIFO head runs inference. There is no worker impersonating the caller
and no request allocation. Completed or cancelled reservations are released
after the engine call returns. Ticket numbers increase monotonically via
`checked_add(1)` (`u64` exhaustion returns `None`, handled as BUSY). No-model
and already-expired calls skip the inference queue and still produce audited fallback.

Waiters sleep interruptibly on a condition variable, with a timeout rounded up
to a jiffy. Expiry is checked before admission, while waiting, before inference,
at most every 4096 multiply-accumulates, and after inference. Signals yield
INTERRUPTED fallback. A deadline is an acceptance/cancellation deadline, not a
hard real-time guarantee of syscall return: wake-up latency, a jiffy of rounding,
a slice of arithmetic and audit/copy overhead can follow it. Late advice is
never selected. Engine buffer contention returns BUSY immediately.

A valid request gets its rule answer on absent model, engine error, expiry,
interruption, queue/engine contention, abstention, low confidence or an unsafe
model answer. Invalid requests return EINVAL, since there is no validated rule
answer to return. Wrong rights give EPERM, bad user addresses EFAULT, unknown
ioctls ENOTTY, inactive service ENODEV. No decisions are fabricated for these
invalid operations.

Every successful CALL has exactly one DECISION record on the real audit chain.
If audit admission fails, CALL copies the rule result with AUDIT_FAILED and
`audit_seq=0`, then returns EAGAIN (flood limit) or EIO (other audit failure).
Callers should retain their local rule and use it on errors. The audit
chain's GAP mechanism accounts for flood losses; individual records are not
guaranteed after its limit is reached. Missing-right refusals are recorded when
that same limit permits. BIND records before updating schema policy. EFAULT on
copy-out can follow a recorded decision; retrying is a new call and record.

## Kernel and engine interfaces

```c
int way_decide(const struct way_decide_request *, struct way_decide_result *);
int way_decide_shadow(const struct way_decide_request *, struct way_decide_result *);
```

`EXPORT_SYMBOL_GPL` exports with the same validation, current-credential check
(`WAY_RIGHT_DECIDE`), queue, deadline, fallback, and audit semantics as CALL.
`way_decide_shadow()` forces `WAY_DECIDE_SHADOW` policy for the call even if
the schema is bound in `WAY_DECIDE_ADVISE` mode. Process context with preemption
enabled and no spinlocks; not usable in the scheduler's scheduling path,
interrupt handlers or direct reclaim. The decision core itself adds no kernel
hooks; the separate experimental OOM hook (`CONFIG_WAY_HOOK`, off by default;
see [way-hook.md](way-hook.md)) calls `way_decide_shadow()` from a post-kill
work item. On audit failure the output contains rule fallback despite the
negative return; on EPERM/EINVAL/ENODEV it is untouched. Input and output
buffers are separate (non-overlapping).

The engine also exposes these `EXPORT_SYMBOL_GPL` functions in `linux/way_engine.h`:

```c
int way_engine_model_get(struct file *, struct way_engine_info *, const void **);
void way_engine_model_put(const void *);
int way_engine_model_run_until(const void *, const s32 *, size_t, u32,
                              s64 *, size_t, struct way_engine_result *, u64);
```

GET snapshots an immutable loaded model and gives one owning reference; PUT
consumes it. RUN_UNTIL takes that handle and an absolute monotonic deadline.
The caller pins the engine module for the lifetime of the handle. The
decision module's linked dependency does so; its unload releases held snapshots.
A run uses try-lock on kernel scratch space and forces a 4096-MAC cancellation
interval even if the engine's measurement parameter disables rescheduling.
Existing `way_engine_run_file` behavior is preserved through the same internal
runner. Unloading/replacing/closing the loading file cannot alter a binding;
rebinding affects subsequent admissions, while queued/running calls retain
the snapshot and policy they started with.

## Audit and source adaptation

The kinds are in `way.h` and the audit kinds table: DECISION 0x0060,
DECIDE_BIND 0x0061, DECIDE_REFUSED 0x0062. DECISION is a 64-byte little-endian
`way_decide_record`: version, schema/version, count, approved mask, rule choice,
final choice, model choice, reason, used authority, confidence, policy, model
binding id, deadline. State and user pointers are not logged. Identity, time,
sequence and hash come from the audit chain. A binding record includes the
engine CRC and parameter count for diagnosis; CRC is not authentication.

Adapted from WayOS2 at `8f039d71b9fea56d4ec2af86bbafb3b94bea97d3`:
`crates/aitypes/src/decision.rs` (private SafeSet), `crates/aitypes/src/fixed.rs`
(P16 denominator) and `crates/aisvc/src/service.rs` (bounds, FIFO, fallback,
authority). Numeric snapshots follow `crates/aischema/src/compositor.rs` at
`6ba1f0777339557b6bb68a15a4fd8820a8cc3801`. Origin notes accompany kernel code.
The two shared Rust logic files forbid unsafe code and compile on the host
unchanged. This is a focused adaptation, not a copy of the old service ABI:

- Four fixed numeric schemas replace rendered text, tokenizer tiers and packs.
- A synchronous sleeping call replaces asynchronous handles, leases and workers.
- The rule choice is supplied and validated explicitly; no model can widen it.
- Raw scorer margins replace normalized model probabilities; ties abstain.
- Kernel snapshots replace the old external model lease.
- The real audit chain replaces the old lossy 36-byte service summary. Both
  rule and model answers fit, and audit backpressure cannot return usable advice.
- No Q16 score API, natural-language renderer, provider or friction action is
  needed by these four scorers. No alloc or unsafe enters the shared logic.

## Verification

From the repository root, with no installation or host kernel use:

```sh
export TMPDIR="$PWD/local/tmp/way-decide"
export XDG_RUNTIME_DIR=/run/user/$(id -u)
export DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export WL_KERNEL_SRC="$PWD/linux"
mkdir -p "$TMPDIR"
sh hosttests/way-decide/run.sh
export WL_KERNEL_OUT=$(sh tools/kernel-variant.sh engine)   # built from main when absent
sh tests/way-decide/run.sh
sh tests/way-decide/regressions.sh
```

The host runner uses `cargo +1.93.1 test --offline` and clippy, using the
standard library with no external crates and keeping build artifacts in private
unit scratch. Guest tests exercise the device and a separately compiled test
module calling `way_decide()`, then unload both product modules (`way_decide_shadow()`
is exercised by `tests/way-hook/run.sh`). No test code is part of a normal image
or product module. Tests use a synthetic zero-weight wide model to keep a real
engine call in flight; no test switches are added to `way_decide.ko`.

On 2026-11-14, at the unit's verification tip (now an ancestor of `main`), 12 host
tests and clippy passed; kernel and modules built without warnings; 17 decision
guest cases passed; and existing suite payloads also passed on that kernel (`way-lsm`
normal 19/19, `way-audit` notpm 16/16, `way-consent` normal 8/8 on that date).
The regression runner copies the unit harnesses, rewrites their artifact paths,
and runs the original test sources and guest payloads; it does not edit the
shared suites. The decision guest also verifies module teardown with live schema
bindings. No host modules or BPF were loaded.
