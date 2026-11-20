# tests/way-lsmorder: the LSM order and the lookups that depend on it

`lsm-order` is the one place the LSM order of a kernel with AppArmor is stated:
`capability,landlock,yama,ipe,way,apparmor,bpf,ima`. A change of order fails here.

Why it matters. The BPF LSM registers every hook from boot and answers each with its default.
Most hooks ask every module and pass a default over, but a few take the first module that
registered the hook: `/proc/<pid>/attr/current` (and `exec`, `prev`), and the audit subject and
object when one module provides contexts. With bpf ahead of apparmor those got BPF's
"not supported" (docs/interfaces/way-instance.md, kernel/configs/way-dev.config).

## Host check (no guest)

    python3 tests/way-lsmorder/order-check.py

Finds every `lsm=` list and `CONFIG_LSM` value in the tracked files and fails on one with bpf
ahead of apparmor, or with modules of `lsm-order` in another relative order. The bpffirst list of
`run.sh` is its one exception, named by file, line and text; an exception that stops matching
fails too. It holds every bare order string of four or more module names in the tracked files
(documents, comments, WAY-LSM lines) to the same rules, and a full order from capability to ima
that names apparmor must be `lsm-order` itself. `--file <path>` checks given files instead, for
instance an old document taken with `git show`.

It is a tripwire over literal spellings on one line, not an enforcement. A list split across a line
continuation, held in a variable (`lsm=$LIST`) or assembled at run time escapes it. Without `--file`
it asks git for the tracked files, so outside a git checkout it stops with git's error; with
`--file` it needs no git and checks only the files given. A built-in list that does not name
apparmor (main's old `CONFIG_LSM="landlock,yama,ipe,way,bpf"`) passes its rules, because such a list
cannot put bpf ahead of apparmor; only a boot shows that `security=apparmor` then appends AppArmor
after bpf. What cannot be spelled around is the guest: the `lsm_order` check of the small modes and
of the instance case reads the order the kernel actually runs.

## Small guest (no lock)

    sh tests/way-lsmorder/run.sh [product|default|bpffirst|all]

Boots the instance kernel (the variant that builds AppArmor) in the small guest of
tools/run-vm.sh, without policy (every task is `unconfined`):

| Mode | Command line | What it shows |
|---|---|---|
| `product` | `security=apparmor` (instance, both images) | the order of `lsm-order` |
| `default` | nothing | the built-in order alone gives the same, AppArmor on |
| `bpffirst` | `lsm=` with bpf ahead of apparmor | the audit subject survives any order (kernel asks it by ID); attr/current is reported, not asserted; no OBJ_PID record is made (it would lose obj= and log an error: the object needs the order), auditing is only switched on and off |

Each boot asserts, one `WAY-LSMORDER ok|FAILED <name>` line each: `lsm_order`;
`attr_current_is_apparmors`, `attr_apparmor_current`; `user_avc_has_apparmor_subject` (an
AUDIT_USER_AVC message, logged even with auditing off, carries `subj=unconfined`);
`signal_info_has_apparmor_subject` (AUDIT_SIGNAL_INFO after a SIGUSR1 to a registered daemon
carries the sender's context); `audit_config_changes_are_allowed` (switching auditing off again
succeeds: the kernel refuses a change whose record cannot carry the subject);
`obj_pid_has_apparmor_object` (an OBJ_PID record under one kill(2) rule carries
`obj=unconfined`); `no_audit_context_errors` (no `audit: error in audit_log_subj_ctx`, `_obj_ctx` or
`audit_log_exit()`, no `audit_panic: N callbacks suppressed`). The guest program is
`guest/audit_probe.c`. A record that kauditd's rate-limited printing has not shown after ten
seconds is sent (or the child killed) once more, with a note; the check fails if neither copy
appears. The signal-information check also needs the probe's exit status 0 (the reply must name
the probe's own pid). Passes when every boot prints `run-vm: PASS`: the judged runner
(tools/judge-boot.sh through tools/run-vm.sh) also fails a boot for any kernel record of priority
0 to 4 that tools/kernel-log.allow does not name, and this suite has no entry there. On a kernel
with main's order the judge fails the product mode by itself on `<3> audit: error in
audit_log_subj_ctx` (and the obj_ctx and audit_log_exit() errors), besides the suite's own
assertions.

## Instance (heavy)

    flock local/locks/lane-heavy.lock sh tests/way-lsmorder/instance.sh

The same checks in the Ubuntu instance (tools/instance/run-instance.sh), under a profile of the
distribution's policy in unconfined or complain mode (`aa-exec -p`), and the kernel log of the
whole boot. Passes when run-instance.sh prints PASS (judged the same way; the instance's command
line carries the limiter pair `sysctl.kernel.printk_ratelimit=1
sysctl.kernel.printk_ratelimit_burst=400`, so the boot's AppArmor records are all printed and no
suppression line is left to fail it). It depends on the audit daemon being off in
the guest (no product path runs one today): a running daemon receives the records and holds the
daemon registration, so the AUDIT_SIGNAL_INFO and OBJ_PID checks become notes, and the last line,
`WAY-LSMORDER <n> failed, <m> not probed`, counts them. The small-guest modes run both checks
unconditionally.

Measured on kernel main (bpf before apparmor): every check above fails but `attr_apparmor_current`
and, with AppArmor off, the error check. Record: local/tmp/way-lsmorder/RESULT.md of the unit
that wrote this suite.
