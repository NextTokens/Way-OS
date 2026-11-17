# way-tools: how a boot is judged

Every suite boots a guest and asks whether it passed. What that question lets through, every
suite lets through, so it is answered in one place: `tools/judge-boot.sh` judges one boot, and
`tools/judge-log.sh` holds the two lists it looks for. `tools/run-vm.sh` (the small guest),
`tools/instance/run-instance.sh` (the instance) and every walk that boots an image call it
once per boot. `sh tests/way-tools/run.sh` checks all of it on the host, without a guest.

## The two lists

- **Failure markers**, at the start of a line of what programs printed: `WAY-<SUITE> FAILED`
  with anything after it, `WAY-<SUITE>-FAILED` as a whole word, and `WAY-TEST exit=<not 0>`.
  `<SUITE>` is capitals and digits (`W1`, `RT2`, `RT3`).
- **Kernel splats**, at the start of a kernel message: BUG and Oops of every kind, a warning
  with its call trace (`WARNING:` as the first word), KASAN, KFENCE, KCSAN, KMSAN, UBSAN and
  kmemleak reports, every lockdep report, RCU stalls, soft and hard lockups, hung tasks, an
  interrupt nobody handles, a panic.

The two are never mixed. A program may print `BUG: ` as data, and a console that programs
write to cannot say who wrote a line, so splats are looked for only in records that are known
to be the kernel's own, and only at the start of a message: the text further on can be a
program's (a task's name, a file's).

## What a kernel log must prove

Guests keep kernel messages off the console while a test runs, so a warning that a test
provokes is not there. The kernel log is fetched from the guest, and a boot passes only when
the log is

- **whole**: nothing is missing from the boot's first record on;
- **ended**: the capture reached the log's end and was not cut short;
- **the kernel's**: the records judged are the kernel's own, not what a program wrote.

| Boot | How the log is fetched | Whole | Ended | The kernel's |
|---|---|---|---|---|
| Small guest (`run-vm.sh`) and signed images of its initramfs | `tools/guest/init` prints `/dev/kmsg` on the console after the test, with every other process killed | Sequence numbers from 0, no gap; `log_buf_len=16M` so that no test fills the ring by accident | The record `WAY-KMSG-LAST <secret>` is in the print, and the end line's secret opens the hash the init printed before any test ran; `WAY-DONE` and the kernel's `reboot: Power down` follow; QEMU ended with status 0 | Records of facility 0 |
| Instance (`run-instance.sh`) | The payload disk's `run.sh` (written by the runner around the payload's) saves `/dev/kmsg` to the results disk | Sequence numbers from 0, no gap; `log_buf_len=16M` | The record `WAY-KMSG-LAST <token of the run>` is in the file | Records of facility 0 |
| Walk of an installed image | The walk asks, through its serial login, for `journalctl -b _TRANSPORT=kernel SYSLOG_FACILITY=0` before the boot ends | The first record is the boot's first, and the journal of that boot never says it missed kernel messages | The end line `WAY-JOURNAL-END status=0 missed=0`, printed after the journal | The journal's transport and facility fields, not a name a program can give itself |

What stays outside the claim:

- **Root in a small guest** can read the init's memory for the secret, or change the kernel
  itself (a module, `/dev/mem`). An agent can do neither, and neither happens by accident.
  Flooding the log does not hide a record: the log then no longer begins at the boot's first
  record (or shows a gap), and the run fails. Clearing the log (`dmesg -C`) does not affect
  `/dev/kmsg`.
- **The payload of an instance run is root in a full system** and is trusted not to forge its
  own evidence; the proof there is against accidents (a full results disk, a capture that
  fails, a ring that wrapped).
- **A walk's journal** is as recent as journald, which trails the kernel by milliseconds, and
  a walk cannot write a last record of its own (its user is not root). The messages of the
  shutdown after the fetch are not judged.
- **Not judged for splats**: the base disk's preparation boot (`tools/instance/prepare.sh`:
  failure markers and a panic only) and boots the firmware refuses, where no kernel starts
  (the walks assert that).

## The allow-list

`tools/judge-log.sh` can hold lines its expressions match that are known and harmless, each
with its reason. It is empty. Its one entry was UBSAN's alignment report, which the debug
variant printed over a hundred times a boot on x86; `kernel/configs/way-debug.config` no
longer sets `CONFIG_UBSAN_ALIGNMENT` (the reason is there). A line is added only when it is
understood. A warning in a suite that passed before is a finding to report, not a line to add.

Not splats, by decision, although they look alarming: an out-of-memory kill with its call
trace (the hook suite provokes them), a program's crash line (`traps: ...`), "used greatest
stack depth", the clock source watchdog's "read timed out", and a kernel notice that has
`WARNING:` further on in its message. `run.sh` holds one case for each.

## The tests

- `run.sh` plays prepared runs through the real scripts with a stand-in for QEMU: each marker
  form and each splat kind through `judge-log.sh`, `run-vm.sh` and `run-instance.sh`; a
  program's alarming text (passes); and the controls for the proof itself: a forged hand-over
  of the kernel log (before the real one, with the guest powered off early, with a forged
  commitment), a ring that wrapped, a gap, a log cut short, a truncated or missing saved log,
  another run's token, a QEMU that failed or ran into its time limit after `WAY-DONE`, a guest
  that did not power off. Every case runs; the last line says how many gave another verdict
  than expected.
- `walks_test.py` (run by `run.sh`) runs the walks' own fetch-and-judge code on a boot object
  that was never started, and checks that every walk reaches it for every boot.
- `real-warning.sh` boots a small guest whose test makes the kernel run a real `WARN_ON()`
  (the kernel's crash-test module, built only by the test fragment `warn.config`) and exits
  0: the run must fail on that warning, and the same guest without it must pass.

`tests/way-redteam/judge-test.sh` keeps its cases about the marker forms on `run-vm.sh`.
