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
- `sh tools/build-kernel.sh` builds; `sh tools/mk-initramfs.sh` packs the small guest;
  `sh tools/run-vm.sh` boots it and judges the serial log by its `WAY-` lines.
- A guest test is a directory with an executable `test.sh`, passed as `WL_GUEST_PAYLOAD`. It
  runs as root **inside the guest** and exits non-zero on failure.
- Tests judge behaviour from outside the product. No test code ships in the kernel image:
  KUnit suites and test modules are built only by test configurations.
- Rust where it fits (plan section 5.3): logic in Rust, C only where kernel Rust has no
  interface or for existing C code. In-kernel code is GPL-2.0-only with an SPDX line.

## Style

- Commit freely with true, plain subjects. Run the relevant tests before committing and say
  in the message what was run.
- Keep files and functions small. Comments say why, not what.
- A fault is fixed when found. One that cannot be fixed at once is written down in the unit's
  report with how to reproduce it.
