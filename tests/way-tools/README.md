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
  kmemleak reports, every lockdep report (the bracketed `[ BUG: Invalid wait context ]`
  among them), the allocator's `BUG <cache> (...)`, list and plist corruption, `refcount_t:`,
  `DEBUG_LOCKS_WARN_ON`, `ODEBUG:`, RCU stalls, soft and hard lockups, hung tasks, an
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
- **ended**: the capture reached the log's end, and what the kernel said after it, up to the
  power-off, was judged too;
- **the kernel's**: the records judged are the kernel's own, not what a program wrote.

| Boot | How the log reaches the judge | Whole | Ended | The kernel's |
|---|---|---|---|---|
| Small guest (`run-vm.sh`) and signed images of its initramfs | `tools/guest/handover.c`, the guest's first process, prints `/dev/kmsg` on the console after the test, with every other process killed | Sequence numbers from 0, no gap; `log_buf_len=16M` so that no test fills the ring by accident | The end line's secret opens the hash that process printed before any test ran. After it the console shows the kernel's messages as they are made, up to `reboot: Power down`; QEMU ended with status 0 | Records of facility 0 in the print; after it nothing but the kernel writes |
| Instance (`run-instance.sh`) | The same program, as the `run.sh` of the payload disk, prints it on the console after the payload, with the payload's control group killed | The same | The same, the shutdown of the instance included | Facility 0 in the print; in the tail, lines with the kernel's time stamp |
| Walk of an installed image that powers off | The walk reads the journal from the boot's disk after the power-off (`tools/boot-journal.sh`) | The first record is the boot's first, and the journal of that boot never says it missed kernel messages | The journal holds its own stop; the console from the power-off request on is judged up to `reboot: Power down` | The journal's transport and facility fields, not a name a program can give itself |
| Walk that stops the machine from outside (seats, phrase) | The walk asks the journal through its serial login just before | The same | The end line printed after the journal; there is no shutdown | The same |

The print is made while the console is still closed to kernel messages, so that none of them
cuts a record in two; then the console is opened for every level, and the end line, with the
secret, goes through the kernel log itself (as does any record made in between), so that the
console shows it as a line of the kernel's: that it shows at all proves the console open.
The end line also names the sequence number of the last record handed over, and the judge
counts the records up to it; so on a console that programs share (the instance's) another
line may fall among the records without harm, and a record that is missing, displaced or
added fails the run. The judge begins a line of its own at every kernel time stamp, because
the kernel writes in its own time and its line can land on one a program was printing.

The hand-over program is one process whose image is fixed before the test starts (a running
program's file cannot be written, and the instance gets the payload disk read-only). After the
test it runs no other program and opens no file by name: the kernel log and the console were
opened before the test. It needs nothing the test could have replaced: `hostile.sh` replaces
every tool on the path, the guest's script, the device nodes and that program's own file.

## The boundary

What root in a guest can still do, exactly:

- **Read the hand-over's secret out of that process's memory** (ptrace, `/proc/<pid>/mem`)
  and then print an end line of its own and power the guest off itself. **Change the kernel**
  (load a module, write kernel memory, start another kernel). Both need plain root. An agent
  under Way is refused them, which the red-team batteries test; the proof here stands on
  that.
- Nothing else hides a record or forges a pass. Replacing files, tools and device nodes does
  nothing. Printing hand-overs of its own does nothing (the end line must open the
  commitment, the first one on the console). Flooding the log fails the run (it no longer
  begins at record 0, or has a gap). `dmesg -C` does not affect `/dev/kmsg`. Powering the
  guest off early, or hanging it, fails the run.
- **In the instance, a process outside the payload's control group** (a unit the payload
  started, or a process that moved itself out) is not stopped by the hand-over. It cannot
  forge the hand-over or hide a record of it. It can print among its lines, which fails the
  run (`hostile-instance.sh`, payload "escaped"). And it can close the console for kernel
  messages again after the hand-over; the judge requires the kernel's own notice of the
  power-off there, so a console that stays closed fails the run, but one that is closed and
  opened again in between would hide a kernel message of that interval. The instance's tail
  is proven for the kernel's own late work and the shutdown, not against such a process.
- In the instance's tail a program's record in the kernel log (systemd writes some during
  the shutdown) cannot be told from the kernel's, because the console shows no priority: one
  that begins like a report would fail the run. That errs to the safe side.
- **A walk** has no test code in the guest and its user is not root. Its journal is the
  system's own: the judge sees what journald recorded. journald says when it missed kernel
  messages and that is checked; a record it dropped without saying so cannot be seen. After
  the journal has stopped, the kernel's last messages are judged on the console, where an
  installed system shows errors and worse only: a warning (not an error) in those last
  moments of a walk's shutdown is not seen.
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
  form and each splat kind through `judge-log.sh`, `run-vm.sh`, `run-instance.sh` and the walk
  form of `judge-boot.sh`, during the test and after the hand-over; a program's alarming text
  (passes); and the controls for the proof itself: a forged hand-over (before the real one,
  with the guest powered off early, with a forged commitment), a ring that wrapped, a gap, a
  damaged record, a console that was not open for the tail, a QEMU that failed or ran into
  its time limit after `WAY-DONE`, a guest that did not power off, a journal without its
  stop. Every case runs; the last line says how many gave another verdict than expected.
- `walks_test.py` (run by `run.sh`) runs the walks' own judges on a boot object that was
  never started, and checks that every walk reaches one for every boot.
- Real guests, on kernels with the kernel's crash-test module (built only by the test
  fragment `warn.config`):
  - `real-warning.sh`: a test makes the kernel run a real `WARN_ON()` and exits 0: the run
    fails on that warning; the same guest without it passes. With the debug variant's
    fragments, the same for an out-of-bounds index that UBSAN reports.
  - `hostile.sh`: the test replaces every tool, the script, the device nodes and the first
    program's file with a forger (`forge.c`) and leaves one running: with a real warning the
    run fails on the warning, without it the run passes.
  - `hostile-instance.sh` (heavy lane): a payload that hides a real warning behind forged
    kernel logs, on the console and in the results; the same with its forger outside the
    control group; and a warning raised by a shutdown hook, after the hand-over. Each fails
    the run; a quiet payload passes.

`tests/way-redteam/judge-test.sh` keeps its cases about the marker forms on `run-vm.sh`.
