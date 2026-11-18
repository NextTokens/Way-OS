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
| Small guest (`run-vm.sh`) and signed images of its initramfs | `tools/guest/handover.c`, the guest's first process, prints `/dev/kmsg` on the console after the test, with every other process killed | Sequence numbers from 0 to the number the end line names, no gap; `log_buf_len=16M` so that no test fills the ring by accident | The end line's secret opens the hash that process printed before any test ran. It opens the console for the kernel's messages before that line: from there to `reboot: Power down` they are on the console and judged; QEMU ended with status 0 | Records of facility 0 in the print; after it nothing but the kernel writes |
| Instance (`run-instance.sh`) | The same program, as the `run.sh` of the payload disk, after the payload: it kills the payload's control group, freezes every other control group (the system manager's too) and stops every process it can signal, prints the log on the console, and powers the instance off itself | The same | The same, the console's tail up to `reboot: Power down` included | Facility 0 in the print; after it nothing but the kernel writes |
| Instance, shutdown judged (`WL_INSTANCE_SHUTDOWN=judged`, and every kept disk) | The same program kills and stops nothing, prints the log and returns; the instance shuts down as usual | The same | The same; the tail is the instance's own shutdown | Facility 0 in the print; in the tail, lines with the kernel's time stamp (this mode trusts the programs of the shutdown) |
| Walk of an installed image that powers off | The walk reads the journal from the boot's disk after the power-off (`tools/boot-journal.sh`) | The first record is the boot's first, and the journal of that boot never says it missed kernel messages | The journal holds its own stop. What the kernel says after that is not judged by a walk | The journal's transport and facility fields, not a name a program can give itself |
| Walk that stops the machine from outside (seats, phrase) | The walk asks the journal through its serial login just before | The same | The end line printed after the journal; there is no shutdown | The same |
| `image-shutdown.py`, once | As a walk, on a copy of the standard image whose boot loader configuration got `ignore_loglevel` | The same | The journal to its stop, then the console from the power-off request to `reboot: Power down` | The journal's fields; on the console, lines with the kernel's time stamp |

The end line is `WAY-KMSG-END <secret> last=<n> status=<s> tail=<console|shutdown>`. It
carries the test's exit status as the hand-over's process saw it (the script's or the payload's
own end, or the signal that ended it; not that of work the test detached): a run passes on that
status, not on a line the test printed, so a test that kills the script around it has not
passed. It names the last record printed, and the judge counts the records up to it.

The log is printed while the console is closed to kernel messages, and read again after every
drain of the console until nothing new is left: however many records arrive while it is
printed, they are printed with it (a log that never stops growing is a failure, and the
hand-over says so). The hand-over writes nothing into the kernel log (the kernel rate-limits
such writes and drops them silently). Before its end line it opens the console for the
kernel's messages of every level and reads once more: every record is in the print or on the
console after the opening, and the console is judged from there to the power-off, the
kernel's own work of powering off included.

A record is printed with each `[` of it written as `\x5b`. So a printed record never holds
what a console line of the kernel begins with, a time stamp in brackets, whatever a program
wrote into the kernel log; and when a kernel line cuts a line of the hand-over in two, the
judge can put them apart again without mistaking a record's text for one.

A boot whose firmware failed to measure it (the EFI stub says so on the console) fails,
whatever passed in it: what a test pins from such a boot is short. A caller that knows its
boot has a TPM and is meant to be measured says `--measured`, and the kernel's `efi:` record
must then name the TPM event log.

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
  begins at record 0, or has a gap). `dmesg -C` does not affect `/dev/kmsg`. Closing the
  console for kernel messages does nothing: the log is read, not the console. Powering the
  guest off early, hanging it, or killing the script fails the run.
- **The instance form is not claimed to hold against a payload that holds root's
  capabilities and sets out to defeat the runner itself** (lead decision, wave 13): a process
  parked in the root control group and resumed by a timer, a file system mounted over the
  control-group tree, a rewritten console level. A general-purpose guest with a system
  manager cannot be made airtight against root from inside. The small-guest form is the one
  whose hand-over is the first process with nothing else alive, and tests that run
  deliberately hostile root-capability agents against the RUNNER belong there.
  What the instance form does claim: every kernel record from boot to the power-off is
  judged when the payload and what it started do not attack the runner; a payload's failure
  is never lost (its exit status is in the hand-over's end line, and its output is passed to
  the console by the hand-over itself, to the last line, before anything is stopped); a
  kernel warning during an ordinary payload, its leftovers, the hand-over and the power-off
  fails the run. For that the hand-over kills the payload's control group, freezes every
  other one (the system manager's too), stops every process it can signal, checks that all
  of it holds (on the control-group tree it opened and verified before the payload ran; any
  state it cannot read is a failure), checks again after its last read, and powers off.
  Instance payloads that run agents today: way-w1, way-agentic (`run.sh`, `w1.sh`), way-prompt,
  way-sak, way-desktop, way-auditload, way-phrase (protocol, unavailable) and way-seats
  (system, admin). They run the product's own agents and probes, some as root, doing what the
  product does (asking for consent, restarting a unit, being refused); none touches control
  groups, the console level, the kernel log's settings or the runner's processes. By what
  they do today none falls outside the claim. The batteries that keep root's capabilities to
  attack (tests/way-redteam, tests/way-redteam2) run in the small guest.
- **An instance whose shutdown is judged** (`WL_INSTANCE_SHUTDOWN=judged`, and every disk
  that is kept) is for payloads that are not hostile: nothing is killed or stopped, so a
  process the payload left running could close the console again after the hand-over, and a
  line it printed with a kernel-shaped time stamp would be taken for the kernel's. The
  kernel's own notice of the power-off is required on that console, so one that stays closed
  fails the run.
- **A walk** has no test code in the guest and its user is not root. Its journal is the
  system's own: the judge sees what journald recorded. journald says when it missed kernel
  messages and that is checked; a record it dropped without saying so cannot be seen. The
  journal stops before the kernel does, and an installed system's console takes errors
  only: what the kernel says in the last part of a walk's shutdown is **not judged**.
  `image-shutdown.py` is the one check where an installed image's shutdown is.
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
  form and each splat kind through `judge-log.sh`, `run-vm.sh`, `run-instance.sh` (both ways
  of ending) and the walk form of `judge-boot.sh`; a program's alarming text, lines shaped
  like the kernel's among it (passes); and the controls for the proof itself: a script
  killed before its exit line, a forged hand-over (before the real one, with the guest
  powered off early, with a forged commitment, printed again once the secret is out), a ring
  that wrapped, a gap, a record too few or too many, a kernel line that cut the end line in
  two, a burst of late records, a console that was closed before the power-off, lines a
  surviving process printed after the instance's end line, a QEMU that failed or ran into
  its time limit, a journal without its stop, a quiet image's shutdown offered as judged.
  Every case runs; the last line says how many gave another verdict than expected.
- `handover-test.sh` (run by `run.sh`) builds the hand-over program for the host and feeds it
  a kernel log that grows while it prints: every record once and in order, whatever the
  burst, and the end line's fields.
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
    control group, and with a process that keeps the console closed: each fails the run. A
    warning raised by a shutdown hook fails a run whose shutdown is judged, and cannot
    happen in a run the hand-over ends. A quiet payload passes both ways. A payload that
    exits 0 and whose last line is a failure marker fails the run on that line.
  - `guest-controls.sh` (needs a built kernel, `WL_KERNEL_OUT`): a script that forges the
    exit text and is killed, or exits 1, fails; a burst of kernel records that runs from
    the test's end to the power-off passes, and every record of it is found, in the
    hand-over's print or on the console after its opening, numbered without a gap;
    records whose text looks like the kernel's time stamps pass.
  - `poweroff-warning.sh` (the same kernel): a warning raised in the kernel's own
    power-off work, after the end line, fails the run; the same guest without it passes.
    Both build the test module of `late-warn/` against that kernel.
  - `image-shutdown.py` (heavy lane): the whole shutdown of an installed image, once.

`tests/way-redteam/judge-test.sh` keeps its cases about the marker forms on `run-vm.sh`.
