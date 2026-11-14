# The kernel fork

- `base.env` names the upstream release (with its published hash) and the Rust toolchain.
- `configs/way-<name>.config` are fragments merged over the kernel's own defaults by
  `tools/build-kernel.sh <name>`. `dev` is the small configuration for the development guest.
- `series/` holds the `way` branch exported as patches (`git format-patch base-v<version>..way`),
  refreshed at each milestone.

The tree itself is `linux/` at the top of the repository. It is a separate git repository,
created by `tools/fetch-kernel.sh` from the release tarball:

- branch `upstream`: the release exactly as published, tagged `base-v<version>`;
- branch `way`: this project's work. Commit kernel changes here.

Parallel work uses git worktrees of `linux/` under `.worktrees/`, each built into its own
output directory:

```sh
git -C linux worktree add ../.worktrees/<unit> -b way-<unit> way
WL_KERNEL_SRC=$PWD/.worktrees/<unit> WL_KERNEL_OUT=$PWD/local/build/kernel-<unit> \
    sh tools/build-kernel.sh dev
```

Our code lives in `security/way/` and `drivers/way/`. Patches to existing files are kept few
and small.
