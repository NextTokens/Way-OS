# way-tools: the verdicts of the two shared runners

`tools/run-vm.sh` (the small guest) and `tools/instance/run-instance.sh` (the instance) decide
whether a guest run passed. Every suite relies on them, so what they let through, every suite
lets through. `sh tests/way-tools/run.sh` checks those verdicts on the host, without a guest: a
stand-in for QEMU plays a prepared run and the runner judges it as it judges a real one.

## What a run needs to pass

Both runners take the two lists from one place, `tools/judge-log.sh`:

- **Failure markers**, at the start of a line: `WAY-<SUITE> FAILED` with anything after it,
  `WAY-<SUITE>-FAILED` as a whole word, and `WAY-TEST exit=<not 0>`. `<SUITE>` is capitals and
  digits (`W1`, `RT2`, `RT3`).
- **Kernel splats**: the head line of a report the kernel prints about itself. BUG and Oops of
  every kind, a warning with its call trace (`WARNING:` as the first word of a kernel message),
  KASAN, KFENCE, KCSAN, KMSAN, UBSAN and kmemleak reports, every lockdep report, "sleeping
  function called from invalid context", "scheduling while atomic", RCU stalls, soft and hard
  lockups, hung tasks, an interrupt nobody handles, a panic.

Both guests keep kernel messages off the console while a test runs, so that they cannot cut a
`WAY-` line in two. A warning that a test provokes is therefore not on the serial console, and
a judge that reads the console alone never sees it. So:

- `run-vm.sh` starts the guest with `way.dmesg`; the guest's init then prints the whole kernel
  log between `WAY-DMESG-BEGIN` and `WAY-DMESG-END` before `WAY-DONE`. A run passes only when
  that print is there and joins the console (below).
- `run-instance.sh` judges, with the serial log, the kernel log the payload service saves on
  the results disk (`results/dmesg.log`) and the kernel's lines of the saved journal
  (`results/journal.log`). A run passes only when the kernel log came back and joins the
  console, or the journal begins at the boot.

The kernel's ring holds 256 KiB, and a kernel log longer than that loses its beginning. The
console shows the log from the boot's first record until the guest takes the console over, so
nothing went unseen as long as the saved or printed log begins with a record that is also on
the console: that is "joins the console". A log that begins later leaves records nobody saw,
and the run fails. The suites' own logs are far from the limit (the largest print of the small
guests is the hook suite's, 77 KiB); the debug variant fills the ring during boot with its
alignment reports, and its print joins the console about 1.6 seconds in.

## The allow-list

`tools/judge-log.sh` has a short list of lines its expressions match that are known and
harmless; each entry says why. Today it has one: UBSAN's alignment report in code outside
`security/way/` and `drivers/way/`, which the debug variant prints over a hundred times in
every boot on x86. A line is added there only when it is understood. A warning in a suite that
passed before is a finding to report, not a line to add.

Not splats, by decision, although they look alarming: an out-of-memory kill with its call
trace (the hook suite provokes them), a user program's crash line (`traps: ...`), "used
greatest stack depth", the clock source watchdog's "read timed out", and a kernel notice that
has `WARNING:` further on in its message. `run.sh` holds one case for each.

## The cases

`run.sh` has a table of marker forms, of lines that look like markers, of splat kinds and of
healthy lines, and runs each through `tools/judge-log.sh`, through `run-vm.sh` and through
`run-instance.sh`; then the cases about the kernel log itself (not printed, not saved, cut
short, overwritten with and without a join) and the places a splat can stand (in the kernel log, on the console at
boot, in the middle of a console line, quoted by a test, in the journal alone). Every case
runs, and the last line says how many gave another verdict than expected.

`tests/way-redteam/judge-test.sh` keeps its cases about the marker forms on `run-vm.sh`.
