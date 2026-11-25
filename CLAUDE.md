# Working in this repository

Read `docs/PLAN.md` first: what is being built, the rules, the work packages.

## Rules that are never broken

1. **Never touch the machine that hosts development.** No `sudo` or any other way to root, no
   package installs, no kernel or module installs, no `insmod`/`modprobe`, no BPF or
   `sched_ext` programs loaded, no `sysctl` or `/sys` writes, no power commands, no changes to
   the desktop session or network. The forked kernel and everything that needs it run only
   inside a guest started with `tools/run-vm.sh` or the instance scripts. Killing processes:
   only ones this project started, by exact id or with a `waylinux` pattern.
2. **Write only inside this folder.** Scratch goes in `local/tmp/`, build output in
   `local/build/`. The two earlier project trees named in `local/paths.env` are read-only
   sources: read them with read-only git commands, copy what is needed with a note of origin,
   and never write there.
3. **Nothing personal or machine-specific in tracked files or commit messages**: no names,
   user names, home or mount paths, host names, addresses.
4. **Bound every heavy job.** Builds and guests go through the scripts in `tools/`, which cap
   memory and CPU. Do not run more than two kernel builds at once on this machine.

## How things are built and tested

- Kernel work is committed in `linux/` (its own repository, branch `main`). A unit may use a
  temporary `tmp/<unit>` branch in `.worktrees/<unit>`; the lead merges it into `main`, removes
  its worktree and deletes the temporary branch. See `kernel/README.md`.
- `sh tools/kernel-variant.sh dev` builds (in the Debian builder guest, the default builder;
  `kernel/README.md`); `sh tools/mk-initramfs.sh` packs the small guest; `sh tools/run-vm.sh`
  boots it and judges the serial log by its `WAY-` lines.
- A guest test is a directory with an executable `test.sh`, passed as `WL_GUEST_PAYLOAD`. It
  runs as root **inside the guest** and exits non-zero on failure.
- Tests judge behaviour from outside the product. No test code ships in the kernel image:
  KUnit suites and test modules are built only by test configurations.
- **"No kernel warning" is part of every guest verdict**, and one script decides it:
  `tools/judge-boot.sh` (lists and rule in `tools/judge-log.sh`, the allow-list in
  `tools/kernel-log.allow`, cases in `tests/way-tools/`). A boot passes only when its kernel
  log was fetched whole (from the boot's first record, no gap), to its end, each record with
  its priority, and holds among the kernel's own records
  - no splat, at any priority; and
  - no record of priority 0 to 4 (emergency to warning), splat or not, that the allow-list
    does not name for that boot. An entry is a pattern for the whole message, its priority,
    a scope (every boot, or a kind of guest, one suite, one kernel configuration fragment)
    and a reason; the judge refuses a list with an entry that has none. An entry is written
    when somebody has looked into the message (a test provokes it on purpose, or it is not
    ours to fix and harmless); what is not plain is the lead's decision. Never to get a
    green run: a message nobody has looked into fails its runs until somebody has.
  The rule holds for these parts of a boot, and not beyond them:
  - with a hand-over (small guests, signed test images, instance runs): every record from
    the boot's first to the hand-over's last read, with its own priority; from that read to
    the power-off, every kernel message of priority 0 to 4 (the hand-over opens the console
    for those alone and shows with a record of its own that they reach it; a message of
    priority 5 to 7 in that interval is not seen);
  - a walk of an installed image: every record of the journal up to the journal's stop in
    the shutdown, and nothing after it.
  How the log is fetched, and since when it has been judged (the priority rule since
  wave 13, round 7; before it only splats were looked for, whatever their priority):
  - small guests (`tools/run-vm.sh`) and signed test images of the same initramfs: the
    guest's first process (`tools/guest/handover.c`, an image fixed before the test) prints
    it on the console at the end, bound to a secret it committed to before the test, with
    the test's exit status; the console then shows the kernel's messages of priority 0 to 4
    up to the power-off. Judged since outer `589ed1e`; by a fixed image since `525b0d8`. Before
    `589ed1e` the console alone was read, and it never showed a warning raised during a test.
  - instance runs (`tools/instance/run-instance.sh`): the same program, as the payload
    disk's `run.sh`: it passes the payload's output on itself, byte for byte, to the
    console and to `results/output.log` until the payload's pipe ends (a writer that still
    holds it once everything is stopped fails the run), kills the
    payload's control group, stops everything else in the instance, hands over, and powers
    the instance off itself, so nothing a payload left running can act or print; the
    console is judged to the power-off. With
    `WL_INSTANCE_SHUTDOWN=judged` (payloads that are not hostile; always for a kept disk)
    nothing is killed, the instance shuts down as usual and that shutdown is judged too.
    The instance form is NOT claimed to hold against a payload that holds root's
    capabilities and sets out to defeat the runner itself (a process parked in the root
    control group and resumed by a timer, a file system mounted over the control-group
    tree, a rewritten console level): a general-purpose guest with a system manager cannot
    be made airtight against root from inside. Tests that run deliberately hostile
    root-capability agents against the RUNNER belong in the small guest, whose hand-over is
    the first process with nothing else alive. What the instance form claims: every kernel
    record from boot to the power-off is judged when the payload and what it started do not
    attack the runner; a payload's failure is never lost; a kernel warning during an
    ordinary payload, its leftovers, the hand-over and the power-off fails the run.
    Judged since `589ed1e` (the kernel logs the instance had always saved for its 1,021
    archived passing runs were judged clean after the fact).
  - walks of installed images (image, Secure Boot, agentic, release): the journal of the
    boot is read from its disk after the power-off: the boot up to the journal's stop. What
    the kernel says after that is not judged by a walk (an installed system's console takes
    errors only); `tests/way-tools/image-shutdown.py` is the one check of an installed
    image's whole shutdown. Walks that stop the machine from outside (seats, phrase) ask
    the journal through their login. Either way the records come from ONE journal query
    that carries each record's priority (`tools/journal-export.py`), up to the moment that
    query read the journal's end (wave 13, round 8; before, a count and eight queries of one
    priority each could miss a record that came in between). Judged since `c379d6d`.
  - A boot whose firmware failed to measure it (the EFI stub says so) fails. Those words
    count only above a boundary no test can reach: the hand-over's commitment, or, for a
    walk of a quiet installed image, where the console stood at the walk's first input.
  - boots that are not judged for splats: the base disk's preparation (`prepare.sh`, markers
    and a panic only) and boots the firmware refuses, where no kernel starts.
  What root in a guest can still do against it is in `tests/way-tools/README.md`.
  A splat or a warning in a suite that passed before is a finding to report.
- Nothing is built while the heavy lane is held: `tools/kernel-variant.sh` refuses to build
  a kernel under it and names the command to run first. The release kernel is the one
  exception (it needs the certificate its suite makes).
- Rust where it fits (plan section 5.3): logic in Rust, C only where kernel Rust has no
  interface or for existing C code. In-kernel code is GPL-2.0-only with an SPDX line.

## Style

- Commit freely with true, plain subjects. Run the relevant tests before committing and say
  in the message what was run.
- Keep files and functions small. Comments say why, not what.
- A fault is fixed when found. One that cannot be fixed at once is written down in the unit's
  report with how to reproduce it.
