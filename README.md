# waylinux

A Linux fork that carries the work of two earlier operating-system projects into a mature
kernel: models as kernel-governed resources, memory the kernel can share and reclaim for AI
workloads, agents governed from below with consent tokens and a tamper-evident audit trail,
and small learned policies inside the kernel. The plan is `docs/PLAN.md`; the road to the first
release is `docs/ROADMAP.md`.

**Status:** the governance work is proven in virtual machines only. Nothing has run on real
hardware, there is no update mechanism, and the images are test builds: do not rely on it yet.
`docs/ROADMAP.md` lists what stands between today and a first release.

## Rules for anyone working here

- **The hosting machine is never touched.** No root, no installs, no kernel modules or BPF
  programs loaded on it. The fork is built as an ordinary user and runs only in virtual
  machines. `.claude/hooks/guard.py` refuses the common mistakes.
- Everything stays inside this folder. `local/` and `linux/` are untracked working areas.
- The kernel tree in `linux/` is its own git repository. Its permanent branch is `main`;
  unit branches under `tmp/` are merged into it and removed.

## Building and booting

```sh
sh tools/fetch-toolroot.sh   # build tools the host lacks, unpacked under local/ (no root)
sh tools/fetch-kernel.sh     # the pinned upstream release, hash-checked, into linux/
sh tools/build-kernel.sh     # configure and build for the development guest
sh tools/mk-initramfs.sh     # a small guest: BusyBox, an init script, the built modules
sh tools/run-vm.sh           # boot it once under QEMU/KVM and judge the serial log
```

The Rust toolchain named in `kernel/base.env` must be installed with `rustup`, with the
`rust-src` component.

## Layout

| Path | What |
|---|---|
| `docs/PLAN.md` | The plan: what the system is and why it is built this way |
| `docs/ROADMAP.md` | The road to the first release: goals, stages and their exit conditions |
| `docs/STATUS.md` | Where the work stands |
| `docs/DECISIONS.md` | Decisions the owner has taken about publication and the first release |
| `kernel/` | Base release, configuration fragments, exported patch series |
| `tools/` | Fetch, build and guest scripts |
| `linux/` | The kernel tree (untracked; its own repository) |
| `local/` | Tool root, downloads, build output, scratch (untracked) |

## Licence

Code in the kernel tree is GPL-2.0-only, as the kernel requires. Everything else in this
repository is GPL-3.0-or-later.
