# The `way` security module: interface as built

Kernel branch `main`. Code in `security/way/`; the user-space interface is
`include/uapi/linux/way.h`, the in-kernel one `include/linux/way.h`. This page is what the next
units code against. Where it and the headers differ, the headers are right.

Enabled by `CONFIG_SECURITY_WAY=y` and `way` in `CONFIG_LSM` (fragment
`kernel/configs/way-lsm.config`). LSM name `way`, `LSM_ID_WAY` = 200.

`SECURITY_WAY` selects `CONFIG_SECURITY_NETWORK` when `CONFIG_AUDIT` or `CONFIG_CONNECTOR` is
built: the socket hooks are what refuse agents Linux audit and the connector's groups (below).
It is a `select`, as in AppArmor, Landlock, Smack and TOMOYO, and not a dependency, on purpose:
in a hand-rolled configuration that leaves the socket hooks out, a dependency would drop the
whole module without a word, and a module built without them would let agents read the audit
log and every process's fork, exec and exit, again without a word. Forcing the option on costs
the hook calls on socket operations, which Landlock, also in this fork's `CONFIG_LSM`, selects
anyway.

## Principal

Every credential carries one. It is copied on fork and reduced by explicit
drop/mint operations and by transitions to a non-root effective uid.

| Field | Type | Meaning |
|---|---|---|
| `id` | u64 | 0: no principal of its own. Otherwise from a kernel counter starting at 1, never reused **within one boot** |
| `acts_for` | uid | The user behind the task. For a minted principal: the minter's real uid, fixed at minting. For id 0: the credential's own real uid |
| `rights` | u64 | Bit mask, below. Bits are only ever cleared |
| `flags` | u32 | Bit 0 `WAY_PRINCIPAL_AGENT`. Never cleared |

The first task holds every right. Rights are inherited as a ceiling and can only shrink.
The kernel keeps at most `MINT|CONSENT_ISSUE|AUDIT_READ|AUDIT_WRITE|DECIDE|MODEL_USE` when an effective uid
is not the global root uid. It checks setuid transitions, exec preparation, and the
post-file-credential exec hook, including setuid executables. No audit record is written
for this automatic transition; a refused use of a removed right is recorded.

| Non-root product process | Rights needed after uid transition |
|---|---|
| Login shell, desktop, user manager, and their children | `MINT|CONSENT_ISSUE` after the PAM session hook; they may mint a confined user agent or request consent. |
| `way-launch agent` child | `MINT` until it mints; its agent then keeps `CONSENT_ISSUE`. |
| Agentic user worker | `MINT` until minting; its agent keeps `CONSENT_ISSUE|AUDIT_WRITE` for requests and fixed audit events. |
| `way-auditlog` link helper and collector | `AUDIT_READ|AUDIT_WRITE` for the link, then `AUDIT_READ` for collection. |
| Prompt kiosks and way-ask service accounts | No Way right required for their assigned functions. |

The uid 1000 to 60000 checks in the root way-launch tool and agentic user-worker role
validate inputs and bound automation service scope; they are not a rights boundary,
and an account outside that range still keeps MINT to mint for itself.
The same user has rights 17 through PAM and 413 through systemd-run --uid or a
system unit with User=; a check requiring an audit right can therefore differ
by route, while direct SHOW and ANSWER are refused on both routes.
For non-agent holders, Linux capabilities gate the retained audit rights:
granting CAP_AUDIT_READ to a non-root unit lets it read the whole audit chain.
DECIDE allows a holder to call the decision core but not to BIND a model;
MODEL_USE allows GET, CREATE, RUN and QUERY on the model store, while LOAD,
registration and other administration require MODEL_ADMIN and stay root-only.
Neither DECIDE nor MODEL_USE maps to a plane service right: only POLICY_ADMIN
and CONSENT_REDEEM do.

The plane, supervisor, nominee, presenter, and reviewed gate retain their stronger
rights only while their effective uid remains global root. A root process with effective
uid 0 and a user's real uid can still keep those rights; creating that shape requires
a root-triggered credential transition. The kernel does not yet bind SHOW and ANSWER
to the supervisor's nomination.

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
| `WAY_OP_MINT_AGENT` | Fresh `id`; `AGENT` set; `acts_for` = caller's real uid; `rights &= op.rights & ~MINT` | `EPERM` without `MINT` or if already an agent; `EBUSY` if the process has more than one thread, shares its memory, or still holds any io_uring in its task context, registered indices, descriptor table or mappings; `EAGAIN` when the minter's audit account is exhausted |

An `EBUSY` mint has made no agent and leaves no `MINT` record, as with the existing
single-thread check.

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
gone, which here means reaped: an exited process that has not been reaped yet still answers
with the principal it had; `EINVAL` `reserved` not 0, `PIDFD_SELF_THREAD` /
`PIDFD_SELF_THREAD_GROUP` used, or a thread's descriptor (`PIDFD_THREAD`), whichever
thread it names and before any other answer about that peer (the rule is written out in
`way-consent.md`); `EACCES` foreign principal; `EFAULT`;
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
- All of this is built in. Three of these functions are exported to loadable modules, GPL-only
  (`EXPORT_SYMBOL_GPL` in `security/way/cred.c`): `way_enabled()`, `way_cred_principal()` and
  `way_cred_has_right()`. The audit chain's `way_audit_record_seq()` is exported the same way
  (`security/way/audit.c`). These four are the `EXPORT_SYMBOL` lines of `security/way` (kernel
  `b6c5e03ee`).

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
which submits the refusal to the audit chain (below, "What the caller sees, and the
record"): an admitted attempt gets a record, and an attempt over the audit limit is refused all
the same and counted for a gap record. No kernel log line is written. One kind of refusal does not pass through it:
a `ptrace_may_access()` check made with `PTRACE_MODE_NOAUDIT`, which is what reading
`/proc/<pid>/stat` does for every process listed. It is refused all the same.

| Refused to a task with `AGENT` | Hook |
|---|---|
| Loading a kernel module (`init_module`, `finit_module`) | `kernel_load_data`, `kernel_read_file` |
| Making the kernel ask for a module (for example a socket of a family with no code loaded) | `kernel_module_request` |
| Unloading a kernel module (`delete_module`), loaded or not, in use or not; `CAP_SYS_MODULE` cannot bypass this | `kernel_module_unload`, a hook this fork adds: upstream has hooks for loading and none for unloading. Called in `delete_module` after the capability check and before the module is looked up or its name is put into the kernel's own audit context, so a refused unload leaves the Way record and no Linux audit record of the module |
| Loading a kernel to start in place of the running one: `kexec_load`, and `kexec_file_load` of any image, signed or not, with its initramfs; taking a loaded image or crash kernel away, by `kexec_load` with no segments or `kexec_file_load` with `KEXEC_FILE_UNLOAD`; `CAP_SYS_BOOT` cannot bypass this | `kernel_load_data`, `kernel_read_file`; `kernel_kexec_unload`, a hook this fork adds and asks in `kexec_file_load` for `KEXEC_FILE_UNLOAD`, after the capability and flag checks and before the kexec lock is taken: that flag reads no file, so no other hook is asked |
| The `bpf(2)` system call, every command | `bpf` |
| Tracing a task whose principal id differs: `ptrace` attach and everything else decided by `ptrace_may_access()` (`process_vm_readv`, `/proc/<pid>/mem`, `pidfd_getfd`, ...) | `ptrace_access_check`, `ptrace_traceme` |
| Opening a perf event, including a task or CPU event; reading, newly mapping or changing one kept from before minting or handed over afterwards. `CAP_PERFMON` cannot bypass this | `perf_event_open`, `perf_event_read`, `perf_event_write` (the latter covers ioctl) |
| Submitting an io_uring request under a registered personality that lacks the agent's own principal, including one a non-agent registers on an agent's post-mint ring; an agent's own personality works | `uring_override_creds`, asked when the request is prepared, not when it runs |
| Signalling a task whose principal id differs, signal 0 included; also through a file's I/O signal owner (`F_SETOWN`), where the signal is silently not delivered | `task_kill`, `file_set_fowner`, `file_send_sigiotask` |
| Every interface the kernel guards with a lockdown reason, when asked for the calling task: `/dev/mem` and `/dev/port`, `/proc/kcore`, registering a kprobe, tracefs, debugfs, MSR writes, `ioperm` and `iopl`, PCI configuration access, unsafe module parameters, ACPI table overrides (kexec has a lockdown reason too; an agent is refused it earlier, by the row above). For an agent the kernel always answers as if locked down | `locked_down` |
| Opening anything on tracefs, debugfs or a bpf filesystem, wherever it is mounted and however the file is reached: directories and read-only files included (lockdown lets world-readable debugfs files through, and a program pinned in a bpf filesystem runs on a plain `open` and `read`), and through an overlay whose layer is one of them, whoever mounted the overlay | `file_open` |
| A fanotify mark on a mount, a filesystem or a mount namespace, and permission events (`FAN_OPEN_PERM`, `FAN_ACCESS_PERM`, `FAN_OPEN_EXEC_PERM`, `FAN_PRE_ACCESS`) on any object | `path_notify` |
| What a fanotify group made with `CAP_SYS_ADMIN` tells its watcher: the process id of whoever caused each event (and its pidfd), and an open file of the object, of each child for a watched directory, opened without a permission check. Not a refusal of the call: `fanotify_init` succeeds and the agent's group gets the group flag `FANOTIFY_UNPRIV`, the one a caller without the capability gets, so its events carry `pid` 0 unless the agent caused them itself and `fd` `FAN_NOFD` (`FAN_NOPIDFD`). It is not in every way such a caller's group: the agent's capability still lets `fanotify_init` take flags that caller is refused (the permission classes, `FAN_REPORT_PIDFD`, `FAN_REPORT_TID`, `FAN_REPORT_FD_ERROR`, `FAN_UNLIMITED_*`, no FID bits). None of them brings the process id or the open file back, as both are withheld when an event is read, and the marks they would need are refused by the row above. Its marks are what they were: one on a readable file or directory works, one on a mount is refused by the row above | `fanotify_group_privileged`, a hook this fork adds and asks in `fanotify_init` of a caller whose `CAP_SYS_ADMIN` would make the group privileged; a non-zero answer makes it unprivileged |
| The same through a fanotify group another task made: one that a task which is no agent made with `CAP_SYS_ADMIN`, marked, and sent to the agent over a socket after it was minted, or that the task held from before it minted. Who reads and who answers is judged at the read and at the answer, whoever made the group. The agent's `read` gets events as its own group reports them (`pid` 0 unless the agent caused the event, `fd` `FAN_NOFD`, `FAN_NOPIDFD`; not a refusal of the call). It is never handed a permission event: with one first in the queue the `read` fails (`EPERM`; or returns the events before it) and the event stays there. Its answer to a permission event (`write`) is refused before it is looked at, whatever group and event it names. Taking marks away from a group made privileged, with `FAN_MARK_REMOVE` or `FAN_MARK_FLUSH`, is refused (`path_notify`, the row above, is asked what is watched, not whose watch it is: it let an agent take `FAN_EVENT_ON_CHILD` off a watcher's permission mark on a directory, and it is not asked for a flush). No event changes state by any of this: the task that waits for an answer is neither let through nor refused on the agent's account | `fanotify_group_use`, a hook this fork adds and asks of the task that uses a group: in `fanotify_read` at most once for a `read`, when the first event tells more than an unprivileged group's (any event of a group made privileged, a permission event of any group); in `fanotify_write`; in `fanotify_mark` for `FAN_MARK_REMOVE` and `FAN_MARK_FLUSH` on a group made privileged, before the object is looked up. Judged by the subjective and the real credentials of the running task |
| Reading or controlling the kernel log: `syslog(2)`, opening `/dev/kmsg` for reading, `/proc/kmsg` (also a read through a descriptor that was already open). Writing to `/dev/kmsg` stays | `syslog` |
| Linux audit: any netlink request that is not a user message (status, rules, features, becoming the daemon), and joining the group that is sent the log. `CAP_AUDIT_CONTROL` and `CAP_AUDIT_READ` cannot bypass this; sending user messages stays, as login programs need | `netlink_send`, `socket_bind`, `socket_setsockopt` |
| The process events connector: joining any group of a `NETLINK_CONNECTOR` socket, by `bind` with groups or `NETLINK_ADD_MEMBERSHIP`. Group `CN_IDX_PROC` is sent the fork, exec, exit, uid and other changes of every process, and upstream lets every user join it; the other groups are for daemons that answer the kernel (device mapper's userspace log, 1-wire, Hyper-V's key-value exchange) and need `CAP_NET_ADMIN`. The socket option's hook is not told the group, so an agent joins none. Opening the socket and sending stay | `socket_bind`, `socket_setsockopt` |

A task that is not an agent is never refused by this module, also when its target is an agent:
a supervisor can trace and stop its agents. Within one principal everything is allowed. The
module does not look at files, the network or resource use; that is Landlock and control
groups, set up by the supervisor before `exec`.

The rows from the lockdown one down are the routes by which a task that holds root
capabilities watches every other task or reads and changes the kernel itself. Linux gates them
with capabilities only (`CAP_SYS_ADMIN`, `CAP_SYS_RAWIO`, `CAP_SYSLOG`, `CAP_SYS_BOOT`,
`CAP_AUDIT_CONTROL`, `CAP_AUDIT_READ`) or with root-only file modes, so an agent that kept its
capabilities walked through them; the connector's process events group Linux does not gate at
all in the initial namespaces. They are refused by the agent flag alone. The launcher still
strips an agent's capabilities; these refusals hold when that is missed.

### What the caller sees, and the record

A refusal is `EPERM` and is submitted to the audit chain as one record. An admitted refusal
record has `result` `-EPERM` and names the agent as subject. The kernel stamps the calling task
as actor when one acted; a deferred signal refusal (an I/O signal, or a signal sent later for
whoever asked) is marked `WAY_AUDIT_F_NO_ACTOR` with no process id (`security/way/audit.c`,
`way_audit_stamp_actor`). The record is charged to the audit account of the agents of its user
(their pool, `security/way/audit_limit.c`) like the older kinds; past that account's limit it is
counted for a gap record instead. The payload is `struct way_audit_refusal`.

| Refused | Call that fails | Kind | `name` | `arg` |
|---|---|---|---|---|
| Module unload | `delete_module` | `REFUSE_MODULE_UNLOAD` 0x0027 | the module named by the caller | 0 |
| Lockdown reason | `open` of `/dev/mem`, `/dev/port`, `/proc/kcore`, a tracefs or debugfs file; `write` that registers a kprobe; `mkdir` of a trace instance (`EINVAL`, as upstream reports it under lockdown); `ioperm`, `iopl`; the sysfs or procfs write | `REFUSE_KERNEL` 0x0028 | the kernel's words for the reason, from `lockdown_reasons[]`: `/dev/mem,kmem,port`, `/proc/kcore access`, `use of kprobes`, `use of tracefs`, `debugfs access`, `raw io port access`, `raw MSR access`, `direct PCI access`, `unsafe module parameters`, ... | 0 |
| Kernel for kexec | `kexec_load`, `kexec_file_load` | `REFUSE_KERNEL` | `kexec` | 0; for `kexec_file_load` with `KEXEC_FILE_UNLOAD` the call's flags (1, or 3 with `KEXEC_FILE_ON_CRASH`) |
| tracefs, debugfs, bpf filesystem | `open`, `openat`; through an overlay also `getdents64` of a merged directory, which opens the lower layer when it is read | `REFUSE_KERNEL` | the filesystem type: `tracefs`, `debugfs`, `bpf` | 0 |
| Kernel log | `syslog`, `open` of `/dev/kmsg` or `/proc/kmsg`, `read` of `/proc/kmsg` | `REFUSE_KERNEL` | `kernel log` | the syslog action (2 read, 3 read all, 10 buffer size, ...) |
| A ring personality with a different principal | `io_uring` request submission | `REFUSE_KERNEL` | `io_uring credentials` | 0 |
| A kept or handed perf event | `read`, `mmap`, `ioctl` | `REFUSE_TRACE` | `perf read` for read and mmap; `perf write` for ioctl | 0 |
| Linux audit | `sendmsg` on a `NETLINK_AUDIT` socket; `bind` with groups; `setsockopt(NETLINK_ADD_MEMBERSHIP)` | `REFUSE_KERNEL` | `audit` | the netlink message type (1000 `AUDIT_GET`, 1001 `AUDIT_SET`, 1013 `AUDIT_LIST_RULES`, ...); 0 for the group |
| Connector group | `bind` with groups on a `NETLINK_CONNECTOR` socket; `setsockopt(NETLINK_ADD_MEMBERSHIP)` on one | `REFUSE_KERNEL` | `connector` | 0 |
| Mark | `fanotify_mark` | `REFUSE_WATCH` 0x0029 | the type of the filesystem watched | `WAY_AUDIT_WATCH_*`: 0 permission events on one object, 1 a mount, 2 a filesystem, 3 a mount namespace |
| A privileged fanotify group | none: `fanotify_init` succeeds with an unprivileged group | `REFUSE_WATCH` | `fanotify` | `WAY_AUDIT_WATCH_GROUP` 4 |
| Events of a privileged group, or a permission event of any group | `read` of the group: none when it returns ordinary events (they come as an unprivileged group's); `EPERM` when a permission event is first in the queue. One record for a `read` that met such an event, none for one that found the queue empty or ordinary events of the agent's own unprivileged group | `REFUSE_WATCH` | `fanotify` | `WAY_AUDIT_WATCH_READ` 5 |
| An answer to a permission event, whatever group the agent writes to | `write` to the group, including its own unprivileged group (which upstream would answer `ENOENT` if no permission event was read) | `REFUSE_WATCH` | `fanotify` | `WAY_AUDIT_WATCH_RESPONSE` 6 |
| Marks of a group made privileged, one or all | `fanotify_mark` with `FAN_MARK_REMOVE` or `FAN_MARK_FLUSH` (this record, and not the one of the Mark row, also when the mark removed is a permission or mount mark) | `REFUSE_WATCH` | `fanotify` | `WAY_AUDIT_WATCH_UNMARK` 7 |

A capability-free agent mostly meets the kernel's own check first (`EPERM` or `EACCES` with no
Way record), as it does for module loading. The exceptions are the kernel log where it is not
restricted (`dmesg_restrict` 0), world-readable files of a debugfs or bpf mount an agent can
reach, Linux audit requests, which are refused at `sendmsg` before the kernel's own check
would answer, and the connector's groups, which any user may join: there the Way refusal comes
first. So no agent can run `dmesg` or listen to process events.

Both kexec calls are refused where the kernel takes the image in, before the lockdown question:
`kexec_load` at `kernel_load_data` (`LOADING_KEXEC_IMAGE`), `kexec_file_load` at
`kernel_read_file` (`READING_KEXEC_IMAGE`). The lockdown question would not do for the file
call. The kernel puts it only where `CONFIG_KEXEC_SIG` is built and the image's signature
failed to verify (`kimage_validate_signature()` in `kernel/kexec_file.c`), so a correctly signed
image would load for an agent that holds `CAP_SYS_BOOT`, and without `CONFIG_KEXEC_SIG` every
image would. `READING_KEXEC_INITRAMFS` and `LOADING_KEXEC_INITRAMFS` are refused as well, for
whatever comes to ask them: today the kernel reads the initramfs only after it has taken the
image, which an agent never gets to, and nothing in the kernel loads one from a buffer. The
product configurations do not build `kexec_file_load` (`CONFIG_KEXEC_FILE` is off); the red-team
kernel builds it for the battery's case.

Taking an image away is refused by both calls too. `kexec_load` with no segments asks
`kernel_load_data` as a load does. `kexec_file_load` with `KEXEC_FILE_UNLOAD` reads no file and
used to ask no hook, so an agent that held `CAP_SYS_BOOT` could take a loaded image or the crash
kernel away (measured on the red-team kernel with no image loaded: the agent was answered 0,
like plain root). It now asks `kernel_kexec_unload`, a hook of this fork's: the hooks kexec asks
already (`kernel_load_data`, the lockdown question) would also have changed what IMA, LoadPin
and lockdown answer root, where this one only the Way module implements. The same capability
lets the agent call `reboot(2)`, which is not covered (below).

**A fanotify group in an agent's hands.** A group is a file. The module used to decide only
when a group is made and when a mark is placed, so a group that plain root made and marked kept
its powers when root sent it to an agent that was already minted: the agent, without
capabilities and just refused a direct open of the same root-only file, read events with the
opener's process id and a readable file of the object, saw every task's opens through a mount
mark, and with a permission group its `FAN_ALLOW` released another process's blocked open while
the maker still held the group; its `FAN_DENY` refused the open (coverage finding of wave 13,
`tests/way-redteam4` `routes`, on kernel `a28e212b8`). Now the task that reads or answers is
judged when it does. What that means for the task that waits on a permission event: nothing an
agent does decides its access. The agent's `read` does not take the event off the queue (an
event read without a file is refused by `fanotify_read()`, so taking it would refuse the access;
letting it through would be the finding again), and its answer is refused unseen. The event
stays for a holder of the group that is no agent, whose `read` gets the process id and the
file and whose answer counts; if there is none, the task waits, killable, until the last
descriptor of the group is closed, which lets it through, as upstream does for any watcher
that stops answering. Tasks that are not agents read and answer as before, also a group an
agent made. Reads of ordinary events from an agent's own group ask no hook and leave no
record; any response write and any permission event are judged whatever the group.

What an agent that holds such a group still has, by decision:

- that an event happened, its kind and its time, for whatever the maker marked, also a mount or
  a filesystem the agent could not have marked; and in the FID modes the handle and name of
  the objects, also in directories the agent may not read. The marks and what they cover are
  the maker's to give, as an open directory is;
- `poll` and `FIONREAD` (that events wait, and how many bytes), and `/proc/<pid>/fdinfo` (the
  marks);
- adding marks it may place itself (one readable file or directory, no permission events), and
  ignore masks for them, to the maker's group; it takes none away. `FAN_MARK_ADD|FAN_MARK_IGNORE`
  on an object the agent may read lands on the maker's existing mark for that group and object
  and silences notification events there; permission bits stay refused by `path_notify`, and
  mount, superblock and mount-namespace marks remain out of reach;
- holding up: while an agent is the only holder left of a permission group, opens of the marked
  objects wait until it closes the group or exits. Nothing at the read or the answer can tell
  that; whoever hands a permission group over keeps a holder that answers;
- an open file an event carried to the task before it minted, and a permission event it read
  before minting, which it can no longer answer: the open waits until the group is released
  (answer before minting);
- whatever a task that is no agent reads for it: a helper that reads the group and passes on
  the process ids or the files, a process that shares its descriptor table with the agent
  (`CLONE_FILES`) without being one, or a separate non-agent that serves it through its own
  `IORING_SETUP_SQPOLL` ring. That is the boundary named below for every refusal.

No ring may be held across minting. If a non-agent registers its own personality on a ring
the agent creates later, `uring_override_creds` refuses the agent's request before it
reaches the fanotify hook. A personality registered by the agent is admitted, and the
fanotify hook still judges both the subjective and the real credentials of the reader or
respondent.

Lockdown reasons that are left alone: the kernel debuggers (`kgdb`, `kdb`, `xmon`), which ask
for whoever is at the debugger and not for the task that was stopped; `xfrm` secrets, asked
while a message is built that other listeners get too; and hibernation, asked whenever the
sleep states are only listed. Nothing is refused outside task context.

**However the file is reached.** `file_open` judges two credentials: the ones the new file
carries (`f_cred`) and the opening task's real credentials. They differ when a filesystem opens
a file of another one for itself. An overlay opens its real file under its mounter's
credentials (`with_ovl_creds()` around `backing_file_open()` in `fs/overlayfs/file.c`, the
directory's lower layers when the merged directory is read), and FUSE passthrough opens its
backing file under the server's; the new file then carries those, so judging `f_cred` alone
let an agent read and list tracefs and debugfs through an overlay that root, or any user in a
user namespace of its own, had mounted (red-team finding RT2-1). Overriding credentials
changes only a task's subjective ones, so the real credentials still say the agent asked. The
agent's open of an overlay file, or its `getdents` of an overlay directory whose lower layer
is one of the three, is refused `EPERM` with the same `REFUSE_KERNEL` record, whose actor is the
agent's process with its own uids (records stamp the running task's real credentials, which
overriding does not change, `way-audit.md`). A non-agent is
not affected: it reads and lists the same overlays. An agent's own overlay was refused before
too, as its credentials are the mounter's. What stays outside: a non-agent process that opens
the file and hands the agent the descriptor, or serves it (its own `IORING_SETUP_SQPOLL` ring,
an NFS server exporting debugfs), acts with
its own credentials; that is the same as any other non-agent doing it for the agent. And an
overlay can serve one directory listing to every descriptor that has it open (one cached
listing per open directory, `ovl_cache_get()` and `ovl_cache_put()` in
`fs/overlayfs/readdir.c`): while a non-agent holds such a directory open and has listed it,
the agent's `getdents` of the same directory may be answered from that listing, without a
new open of the lower layer the refusal guards; once the non-agent has closed it there is
nothing to share, and a listing built for the agent opens the lower layer and is refused.
What the agent can learn that way are names the non-agent is listing.

Two things follow from answering "locked down" for one task and not for the system. A tracefs
file or directory is only created when the kernel is not locked down, so an agent that makes
the kernel create one (it would need root to do so: a trace instance, a driver bound by hand)
gets nothing created; and the refusals come from `security_locked_down()`, so a new reason
upstream adds is refused for agents without a change here.

### Left to file permissions, Landlock and namespaces

The module does not label files and does not look at the network. These routes stay with the
mechanism named, on purpose:

| Route | Who gates it | Why it is left |
|---|---|---|
| inotify, dnotify and fanotify marks on one file or directory | Read permission on the object, and Landlock | Watching what one may read is ordinary use (build tools, editors), so the mark stays. What made a fanotify mark more than that, the process id of whoever touched the object and an open file of it or of each child, came from a group made with `CAP_SYS_ADMIN`; an agent's group is made without those powers, and a group another task made is read by an agent as its own would be (both above). Such a group still reports that an event happened on a watched object, its kind and its time, and in the FID modes the handle and name of a watched directory's children: what inotify and reading the directory tell already. `path_notify` cannot tell a fanotify group from inotify, so the decision is taken where the group is made and where it is read and answered, by hooks of this fork's. An inotify descriptor carries no process id, no file and no decision, whoever made it, and dnotify delivers a signal through the file's owner, which `file_send_sigiotask` judges; neither needed a change. Fanotify is not built in this fork's configurations; only the red-team kernel has it |
| Files under root-only modes: `/proc/kpageflags`, `/proc/kpagecount`, `/proc/kpagecgroup`, the addresses in `/proc/kallsyms`, the IMA measurement list and TPM event log in securityfs, pstore | File modes, Landlock | Plain files to the kernel, with no hook that tells them from others. An agent with uid 0 or `CAP_DAC_OVERRIDE` and no Landlock domain reads them as it reads every file. pstore (kernel logs of earlier boots) is not built; if it is, add its type to the `file_open` list |
| Device nodes: disks, `/dev/input/*`, `/dev/vcs*`, `/dev/uinput` | File modes, Landlock (which the launcher sets up; see `way-desktop.md`) | Same reason: files |
| `/proc/<pid>` entries that are not behind `ptrace_may_access()` (`cmdline`, `stat`, `status`, `comm`, `cgroup`) | The supervisor: a pid namespace, or `hidepid=` on the mount, which asks the trace check the module refuses | World-readable by upstream design |
| Packet and raw sockets, netfilter logging and queueing, traffic control; taskstats (accounting of every task, built in) | `CAP_NET_RAW`, `CAP_NET_ADMIN` and the network namespace | The module does not look at the network and Landlock mediates TCP only. An agent that keeps these capabilities in the host's network namespace can capture other principals' traffic and read every task's accounting; nothing else in the kernel layer stops it |
| The Way audit chain itself (`WAY_IOC_AUDIT_READ`) | `WAY_RIGHT_AUDIT_READ` together with `CAP_AUDIT_READ` (`way-audit.md`) | Mediated by a right, which the supervisor drops |
| A descriptor or mapping held before minting, or handed to an agent afterwards | The minter and the hander for retained objects; the listed use hooks where upstream offers one | **Carry it (from reading the code):** an open tracefs, debugfs or bpf file, a `/dev/kmsg` descriptor already opened for reading, a connector socket already joined to a group, and `/dev/mem` or perf mappings made before minting; their use has no matching Way check. A pre-mint perf mapping keeps delivering samples, and `prctl(PR_TASK_PERF_EVENTS_ENABLE)` can re-enable a kept event without a perf use hook (from reading the code). **Checked at use (measured in guests):** a read of `/proc/kmsg`, a fanotify group read or response, and perf event read, new mmap or ioctl, including `PERF_EVENT_IOC_SET_BPF`. **Checked at use (from reading the code):** kprobe registration. A request prepared before minting keeps the credentials it was prepared with, which is why a ring must not survive minting: an earlier, narrower holding rule left shapes in which such a request ran after minting under its old credentials (both measured; both closed; both guarded by `tests/way-lsm/guest/t_credentials.c`). Minting now returns `EBUSY` while **any** ring remains in the task context, through a registered index together with the task context (registration adds the context), in the descriptor table or in mappings, including SQPOLL. The mapping-only holding rule has no measured leak. A launcher must close every ring fd, unmap every ring mapping, unregister every index, and wait for the kernel's ring teardown worker before minting. A bounded retry after release accommodates asynchronous teardown: the test tries 100 times about 1 ms apart, fails if the bound is exhausted, and observed at most 16 retries. When another task keeps alive a ring the minter submitted to, `EBUSY` lasts without a bound, including after exec (from reading the code); the pending requests make this necessary. `uring_override_creds` is asked when a request is prepared, not when it runs; since no pre-mint ring survives minting, a previously prepared request cannot run as the agent, while the hook still refuses a foreign personality registered on a new ring. The foreign-personality case and the new perf cases (new mmap and the ioctl table beyond `RESET`) are regression tests, without a fail-before claim; kept and handed perf `READ` and `RESET` had fail-before evidence in round two. A sibling sharing the descriptor table but not memory can create a ring after the check: that ring is a new handoff by an independent creator, whose own credentials are not retained from the agent's pre-mint state, and the hander remains responsible for its authority. A separate non-agent can still open or serve data for the agent with its own credentials. |

Not covered, by decision or not yet: changing another task's scheduling, priority or limits
(needs no capability within one uid), `reboot(2)` and the other power commands, starting a
kexec image that is already loaded among them, mounting (`CAP_SYS_ADMIN`; a fresh `/proc` mount has no `hidepid`), kernel keyrings of the same
uid, and the retained objects marked "carry it" above.

## For the units that build on this

- **A principal is a value, not an object.** It is four numbers in the credential. There is no
  per-principal kernel object, no count of tasks and no notice when the last task of a
  principal exits. A unit that keeps state per principal keys it by `id` and ages it out
  itself, or first gives the blob a counted object (`cred_prepare` and a new `cred_free` hook
  in `security/way/cred.c`).
- **Recording refusals.** `way_refuse()` is called with spinlocks held or under RCU in several
  hooks (`ptrace_access_check`, `ptrace_traceme`, `task_kill`, `file_send_sigiotask`).
  The audit chain's record path takes one spinlock with interrupts off and does not allocate
  (`security/way/audit.c`, `way_audit_write`), so it can be called where sleeping is not
  allowed. An agent can cause refusals as fast as it can make system calls, and a refused I/O
  signal repeats as the file's I/O events repeat, so records are limited per principal
  (`security/way/audit_limit.c`; `way-audit.md`, "The limit per principal"). Minting and
  dropping happen in `security/way/attr.c` in process context and are recorded: a mint as
  `MINT` before the new credential is committed (a mint whose record is refused does not
  happen), a refused mint as `MINT` with `-EPERM`, and a drop as `DROP` once it is committed
  (a drop is committed before its record is submitted, so a principal over its limit still
  drops; a drop that removes no right writes no record; `way_drop`).
- **New requests on `/dev/way`** go in the `switch` in `security/way/dev.c`. Magic `0xE8`;
  number `0x01` is taken.
- **New rights** are new bits in `include/uapi/linux/way.h`; `WAY_RIGHTS_ALL` must cover them
  and the KUnit case `rights_are_ten_separate_bits` will ask for an update.
- **Rust.** `way_enabled()`, `way_cred_principal()`, `way_task_principal()` and
  `way_cred_has_right()` are real functions and can be bound once `linux/way.h` is added to
  `rust/bindings/bindings_helper.h`. The rest are `static inline` and need a line each in
  `rust/helpers/` to be called from Rust.
- **Loadable modules.** `way_enabled()`, `way_cred_principal()`, `way_cred_has_right()`, and
  `way_audit_record_seq()` are exported with `EXPORT_SYMBOL_GPL` (`security/way/cred.c`;
  `security/way/audit.c`). A unit built as
  a module that calls another function adds `EXPORT_SYMBOL_GPL` for it.

## Tests

- `tests/way-lsm/`: guest tests, from outside. `sh tests/way-lsm/run.sh normal`.
- `tests/way-redteam/guest/rt_lsm.c`, group `lsm/capped-agent-routes`: an agent that kept every
  root capability tries each row from module unloading down and must get `EPERM` and a record;
  plain root runs the same probes first and must get through.
  `sh tests/way-redteam/run-rt.sh normal`.
- `tests/way-lsm/guest/t_handed.c`: a fanotify group plain root made, in an agent's hands (sent
  after minting, held from before, read through a ring personality): what its read tells, that it
  decides no permission event and takes no mark away, the records, and root reading the same
  group. Runs with the routes below.
- `tests/way-redteam4/routes.c`: the transfer cases that found it, with a capability-free agent
  of another uid. `sh tests/way-redteam4/run.sh routes`.
- `tests/way-lsm/guest/t_routes.c`: the connector, `kexec_file_load(KEXEC_FILE_UNLOAD)` and the
  fanotify group, each with its record and a non-agent that gets through. The normal image
  builds only the connector; `sh tests/way-lsm/run.sh routes` runs these tests alone on the
  red-team kernel, where all three must be there.
- `security/way/way_test.c`: KUnit suite `way` for the rules, and
  `security/way/audit_limit_test.c`, suite `way_audit_limit` for the accounts of the audit
  limit (included into `audit_limit.c`), both built only by
  `kernel/configs/way-lsm-test.config`, which alone builds KUnit (`CONFIG_KUNIT`).
  `sh tests/way-lsm/run.sh kunit`.
- `sh tests/way-lsm/run.sh off` boots the normal image without `way` in the LSM list and
  checks that the module is then absent.
