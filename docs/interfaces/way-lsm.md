# The `way` security module: interface as built

Kernel branch `main`. Code in `security/way/`; the user-space interface is
`include/uapi/linux/way.h`, the in-kernel one `include/linux/way.h`. This page is what the next
units code against. Where it and the headers differ, the headers are right.

Enabled by `CONFIG_SECURITY_WAY=y` and `way` in `CONFIG_LSM` (fragment
`kernel/configs/way-lsm.config`). LSM name `way`, `LSM_ID_WAY` = 200.

## Principal

Every credential carries one. It is copied on fork, kept across exec (set-id programs
included), and changes only through the two operations below.

| Field | Type | Meaning |
|---|---|---|
| `id` | u64 | 0: no principal of its own. Otherwise from a kernel counter starting at 1, never reused **within one boot** |
| `acts_for` | uid | The user behind the task. For a minted principal: the minter's real uid, fixed at minting. For id 0: the credential's own real uid |
| `rights` | u64 | Bit mask, below. Bits are only ever cleared |
| `flags` | u32 | Bit 0 `WAY_PRINCIPAL_AGENT`. Never cleared |

The first task holds every right, so **every task holds every right until an ancestor drops
it**. A right is a ceiling that is inherited, not a grant: a unit that needs "only the consent
prompt holds `CONSENT_ISSUE`" depends on whoever starts the session dropping it everywhere
else. Nothing does that yet.

## Rights

| Bit | Name | Bit | Name |
|---|---|---|---|
| 0 | `WAY_RIGHT_MINT` | 5 | `WAY_RIGHT_CONSENT_PRESENT` |
| 1 | `WAY_RIGHT_MODEL_ADMIN` | 6 | `WAY_RIGHT_CONSENT_REDEEM` |
| 2 | `WAY_RIGHT_MODEL_USE` | 7 | `WAY_RIGHT_AUDIT_READ` |
| 3 | `WAY_RIGHT_DECIDE` | 8 | `WAY_RIGHT_AUDIT_WRITE` |
| 4 | `WAY_RIGHT_CONSENT_ISSUE` | 9 | `WAY_RIGHT_POLICY_ADMIN` |

`WAY_RIGHTS_ALL` = `0x3ff`. Only `MINT` is tested by this unit. The others are named here once;
the unit that tests a right decides exactly what it allows.

## Reading and changing one's own principal

Through `lsm_get_self_attr(2)` and `lsm_set_self_attr(2)` with attribute `LSM_ATTR_CURRENT`
and a `struct lsm_ctx` whose `id` is `LSM_ID_WAY`. Any other attribute: `EOPNOTSUPP`.

**Get** returns one `lsm_ctx` (`flags` 0, `ctx_len` 24, `len` 56) whose value is:

```c
struct way_principal {      /* 24 bytes */
	__u64 id;
	__u64 rights;
	__u32 flags;
	__u32 acts_for;     /* uid in the caller's user namespace */
};
```

**Set** takes an `lsm_ctx` with `flags` 0 and `ctx_len` 16 whose value is:

```c
struct way_op {             /* 16 bytes */
	__u32 op;           /* WAY_OP_DROP 1, WAY_OP_MINT_AGENT 2 */
	__u32 reserved;     /* 0 */
	__u64 rights;       /* the rights to keep */
};
```

| Operation | Effect | Errors |
|---|---|---|
| `WAY_OP_DROP` | `rights &= op.rights`. Always allowed. Unknown bits are ignored | |
| `WAY_OP_MINT_AGENT` | Fresh `id`; `AGENT` set; `acts_for` = caller's real uid; `rights &= op.rights & ~MINT` | `EPERM` without `MINT` or if already an agent; `EBUSY` if the process has more than one thread or shares its memory; `EAGAIN` when the minter's audit account is exhausted |

Anything malformed (unknown `op`, non-zero `reserved` or `flags`, wrong `ctx_len`): `EINVAL`.

Both act on the **calling thread**, as `capset(2)` does; tasks created afterwards inherit the
result. A supervisor makes an agent by `fork`, `WAY_OP_MINT_AGENT` in the child, then `exec`.
Minting takes away nothing the caller already holds (open descriptors, a process it already
traces), so the child closes what the agent must not have before it mints or execs. There is
no operation that adds a right, clears `AGENT`, or changes `id` or `acts_for` afterwards, and
an agent can never mint.

## Asking who a peer is: `/dev/way`

A misc device, mode 0666, no right needed to query one's own principal. One ioctl:

```c
struct way_peer {           /* 32 bytes */
	__s32 pidfd;                     /* in */
	__u32 reserved;                  /* in: 0 */
	struct way_principal principal;  /* out */
};
#define WAY_IOC_PEER _IOWR(0xE8, 0x01, struct way_peer)
```

`pidfd` is a process descriptor: from `SO_PEERPIDFD` on a connected socket, `pidfd_open(2)` or
`clone3(2)`. The answer is the principal of that process (its thread-group leader's own
credentials) **at the time of the call**, with `acts_for` in the caller's user namespace.
A process has one minted principal (minting needs a single thread and later threads inherit);
only `rights` can differ between its threads, and the leader's are reported.
Initial-namespace root services may query a peer. Other callers may query only a process
whose principal id **and** `acts_for` uid match their own; a foreign peer returns `EACCES`.
Global audit reads require Linux `CAP_AUDIT_READ` as well as the Way right.
For `USER` emission, an agent's narrowed `AUDIT_WRITE` right suffices without
Linux capabilities; non-agent emitters also need `CAP_AUDIT_WRITE`. The
dedicated collector needs both Linux audit capabilities for its startup
boot-link record, then retains only the Way `AUDIT_READ` right while collecting.

Errors: `EBADF` not an open descriptor or not a process descriptor; `ESRCH` the process is
gone; `EINVAL` `reserved` not 0 or `PIDFD_SELF_THREAD` /
`PIDFD_SELF_THREAD_GROUP` used; `EACCES` foreign principal; `EFAULT`;
`ENOTTY` any other request. Nothing is written on failure.

## In-kernel interface (`#include <linux/way.h>`)

```c
struct way_kprincipal { u64 id; u64 rights; kuid_t acts_for; u32 flags; };

bool way_enabled(void);
void way_cred_principal(const struct cred *cred, struct way_kprincipal *p);
void way_task_principal(struct task_struct *task, struct way_kprincipal *p);
void way_current_principal(struct way_kprincipal *p);
bool way_cred_has_right(const struct cred *cred, u64 rights);
bool way_current_has_right(u64 rights);
bool way_principal_is_agent(const struct way_kprincipal *p);
void way_principal_name(const struct way_kprincipal *p, struct way_principal_name *name);
void way_principal_to_user(const struct way_kprincipal *p, struct user_namespace *ns,
			   struct way_principal *up);
```

- A `way_kprincipal` is a copy and holds no reference. Credentials do not change once
  committed, so it stays true for the credential it came from. `acts_for` is already resolved
  (own uid when `id` is 0).
- `way_cred_principal()` is for the acting side: pass `current_cred()` or the `f_cred` of a
  file. `way_task_principal()` is for a task acted upon: it reads the task's own credentials
  under RCU; the caller holds a task reference or the RCU read lock.
- `way_*_has_right(rights)` is true when **all** the given bits are held.
- `way_enabled()` is false when the module is built in but left out of the `lsm=` list. Then no
  credential has a principal or any right: `has_right` is false and principals read as id 0
  with no rights. Units that depend on principals should refuse to work in that case. The same
  answers are compiled in when `CONFIG_SECURITY_WAY` is off.
- All of this is built in. Nothing is exported to loadable modules yet.

### Naming a principal in an audit record

```c
struct way_principal_name {  /* 16 bytes, little endian */
	__le64 id;
	__le32 acts_for;     /* uid in the initial user namespace */
	__le32 flags;
};
```

`way_principal_name()` fills it. The same principal gives the same bytes on any machine. `id`
repeats after a reboot, so a record that must be told apart across boots needs the boot as
well. Rights are left out on purpose: they shrink while the principal stays the same.

## What an agent is refused

All in `security/way/enforce.c`; each returns `EPERM` through one function, `way_refuse()`,
which is where the audit chain can record refusals. Today it writes a rate-limited line to the
kernel log (`way: agent <id> refused: <what>`). One kind of refusal does not pass through it:
a `ptrace_may_access()` check made with `PTRACE_MODE_NOAUDIT`, which is what reading
`/proc/<pid>/stat` does for every process listed. It is refused all the same.

| Refused to a task with `AGENT` | Hook |
|---|---|
| Loading a kernel module (`init_module`, `finit_module`) | `kernel_load_data`, `kernel_read_file` |
| Making the kernel ask for a module (for example a socket of a family with no code loaded) | `kernel_module_request` |
| The `bpf(2)` system call, every command | `bpf` |
| Tracing a task whose principal id differs: `ptrace` attach and everything else decided by `ptrace_may_access()` (`process_vm_readv`, `/proc/<pid>/mem`, `pidfd_getfd`, ...) | `ptrace_access_check`, `ptrace_traceme` |
| Opening a perf event, including a task or CPU event; `CAP_PERFMON` cannot bypass this | `perf_event_open` |
| Signalling a task whose principal id differs, signal 0 included; also through a file's I/O signal owner (`F_SETOWN`), where the signal is silently not delivered | `task_kill`, `file_set_fowner`, `file_send_sigiotask` |

A task that is not an agent is never refused by this module, also when its target is an agent:
a supervisor can trace and stop its agents. Within one principal everything is allowed. The
module does not look at files, the network or resource use; that is Landlock and control
groups, set up by the supervisor before `exec`.

Not covered, by decision or not yet: unloading modules, `kexec`, changing another task's
scheduling or limits, and whatever the caller held before minting.

## For the units that build on this

- **A principal is a value, not an object.** It is four numbers in the credential. There is no
  per-principal kernel object, no count of tasks and no notice when the last task of a
  principal exits. A unit that keeps state per principal keys it by `id` and ages it out
  itself, or first gives the blob a counted object (`cred_prepare` and a new `cred_free` hook
  in `security/way/cred.c`).
- **Recording refusals.** `way_refuse()` is called with spinlocks held or under RCU in several
  hooks (`ptrace_access_check`, `ptrace_traceme`, `task_kill`, `file_send_sigiotask`).
  Whatever the audit chain does there must not sleep. An agent can cause refusals as fast as it
  can make system calls, and a refused I/O signal repeats with every I/O event, so records
  need a limit per principal. Minting and dropping happen in `security/way/attr.c` in process
  context and may sleep; neither is recorded yet.
- **New requests on `/dev/way`** go in the `switch` in `security/way/dev.c`. Magic `0xE8`;
  number `0x01` is taken.
- **New rights** are new bits in `include/uapi/linux/way.h`; `WAY_RIGHTS_ALL` must cover them
  and the KUnit case `rights_are_ten_separate_bits` will ask for an update.
- **Rust.** `way_enabled()`, `way_cred_principal()`, `way_task_principal()` and
  `way_cred_has_right()` are real functions and can be bound once `linux/way.h` is added to
  `rust/bindings/bindings_helper.h`. The rest are `static inline` and need a line each in
  `rust/helpers/` to be called from Rust.
- **Loadable modules.** Nothing is exported. A unit built as a module adds
  `EXPORT_SYMBOL_GPL` for what it calls.

## Tests

- `tests/way-lsm/`: guest tests, from outside. `sh tests/way-lsm/run.sh normal`.
- `security/way/way_test.c`: KUnit suite `way` for the rules, built only by
  `kernel/configs/way-lsm-test.config`. `sh tests/way-lsm/run.sh kunit`.
- `sh tests/way-lsm/run.sh off` boots the normal image without `way` in the LSM list and
  checks that the module is then absent.
