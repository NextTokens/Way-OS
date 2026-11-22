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
counts their copies in the log; `guest/setval.c` makes single writes to the sysctl and reports
the kernel's answer.

Every count is in one window, and the case shows it. The boot cases use the first window, opened
during the boot by kauditd's first copy before the command line's values were applied (that copy
stands before `Run /init as init process`; checked); it began at 0 s or later and the command line
made it 60 s long, so a test that ends before 59 s of uptime ran inside it. The sysctl cases open
a window of their own (`fresh_window`): the interval made 1 s, a wait of 2 s, one record (the
opener), then the case's interval: any window from then on began after the wait started, and the
case ends a second before that start plus the interval. Every case also checks that no notice of
suppressed copies has been printed before its end (the kernel prints one at the first call after a
window with suppressions has ended). "Passed before" below is the audit copies in the window
before the case's flood (the opener's, or the boot's: one in every boot seen).

| Case | Setting | What it shows | Verdict of the run |
|---|---|---|---|
| boot-allows | command line `printk_ratelimit=60`, `printk_ratelimit_burst=400` | 40 records: all 40 copied | pass |
| sysctl-allows | window opened at the default 10; then 60 s and 400 written | 40 records: all 40 copied | pass |
| boot-forbids | command line 60 s and a burst of 3 | 40 records: exactly 3 less what passed before are copied (2), and the first window holds at most 3 audit copies (or what it had let through before the values applied, if more) | fails on the notice alone, its count 40 less the copies |
| sysctl-rewrite | window at 10; 60 s and 3 written; 3 written again before each of 40 records | exactly 3 less what passed before are copied (2): a rewrite grants nothing | fails on the notice alone, its count 40 less the copies |
| sysctl-negative | window at 10; 60 s and 7 written; then -1 | the -1 is refused (`EINVAL`), the burst stays 7, 5 records are all copied and no warning follows (a stored negative burst made the limiter warn) | pass |
| sysctl-noop | window at 10; 60 s and 5 written; a write of nothing, and `400` written at offset 1 | both writes succeed and change nothing; the rest of the burst (5 less what passed) is copied | pass |
| sysctl-lowraise | window at 10; 60 s and 5 written | 10 records: 5 less what passed are copied (4); then 0 and 5 written; 10 records more: none copied (lowering to the minimum and raising grants nothing) | fails on the notice alone, its count 20 less the copies |
| sysctl-stress | window at 10; interval 15 s | a smoke test: three writers alternate the bursts 3 and 20 as fast as they can while records are made for about 8 s of the window: at most 20 less what passed are copied, and the log has no warning but the notice | fails on the notice alone, its count what was sent less the copies |

The proof that nothing passes beyond the burst in force under concurrency is the reasoning on the
code (the unit's record), not the stress case, which only shows that a busy writer and a flood
together raise no warning and no excess on the boots run.

Kernel `main` before series patch 0055 fails boot-allows, sysctl-allows, boot-forbids,
sysctl-rewrite, sysctl-negative and sysctl-lowraise, the same way on every boot: the window keeps
the burst it opened with, 10 (so 9 of 40 copied, the opener or the boot's start record having
taken one), and the negative value is stored and makes the limiter warn. sysctl-noop and
sysctl-stress pass there too: `main` never applies a written burst to a running window, so it can
neither undo a writer by a write of nothing nor exceed the larger burst; they hold the line for the
patch (whose first form re-applied the value read before a write of nothing). With 0055
(`printk: apply a new rate limit burst to the interval that is running`) every case is as the
table says.
