# tests/way-ratelimit: the kernel log's rate limiter follows its setting from the first record

## Run

    flock local/locks/lane-heavy.lock sh tests/way-ratelimit/run.sh

Boots the `dev` variant in the small guest of `tools/run-vm.sh` once per case, the case and the
limiter's values on the kernel command line, and runs `test.sh` there. Takes `WL_KERNEL_SRC`, or
`WL_KERNEL_OUT` for a build that exists. `WL_RATELIMIT_CASES` picks cases, `WL_RATELIMIT_BOOTS`
boots each one that many times (default 1), `WL_RATELIMIT_SCRATCH` is where each boot's output
goes. One line `WAY-RATELIMIT ok|FAILED <check>` per check, one `way-ratelimit: <case> <n>: ok|FAILED`
per boot, and a last line `way-ratelimit: PASS|FAIL`. This suite has no entry in
`tools/kernel-log.allow`.

The guests run no audit daemon, so kauditd copies each Linux-audit record to the kernel log
through `printk_ratelimit()` (kernel/audit.c, `kauditd_printk_skb`): a record the limiter lets
through has a copy, one it suppresses has none. The records are the test's own
(`guest/auditrec.c`: `AUDIT_USER_AVC` messages, each acknowledged before the next), and the test
counts their copies in the log.

| Case | Command line | What it shows |
|---|---|---|
| boot-allows | `printk_ratelimit=60`, `printk_ratelimit_burst=400` | The limiter's first window was opened during the boot by kauditd's first copy, before the command line's values were applied (that copy stands before `Run /init as init process` in the log; checked). 40 records: all 40 copied, and the test ran inside that window. The run passes |
| sysctl-allows | none | A record opens a window at the default burst of 10; the test then writes 60 and 400 to the two sysctls. 40 records: all 40 copied. The run passes |
| boot-forbids | `printk_ratelimit=60`, `printk_ratelimit_burst=3` | The control. The first window, opened at the default before the values applied, holds at most 3 audit copies in all (or what it had let through before the values applied, if that was more), whatever the flood: 40 records, at most 2 of them copied. The run fails on one fault alone: the kernel's notice `kauditd_printk_skb: N callbacks suppressed` (priority 4), which the hand-over's flush brings into the judged log, as it must |
| sysctl-rewrite | none | The second control: a writer cannot use the change to print. A record opens a window at 10; the test writes 60 and 3, then writes 3 again before each of 40 records: at most 3 copied. The run fails on the notice alone, as boot-forbids |

Why it is deterministic: the interval of 60 s keeps the window that is under test running for the
whole test (a few seconds of a boot), and the interval applies at once (the limiter reads it at
every call); the burst is the only thing that differs. Kernel `main` before series patch 0055
fails every case, the same way on every boot: the window keeps the burst it opened with, 10, so
boot-allows copies 9 of 40 (kauditd's start record took one), sysctl-allows 8 of 40, boot-forbids
lets 10 audit copies into its first window and sysctl-rewrite 8. With 0055 (`printk: apply a new
rate limit burst to the interval that is running`) every case is as the table says.
