# The kernel fork

- `base.env` names the upstream release (with its published hash) and the Rust toolchain.
- `configs/way-<name>.config` are fragments merged over the kernel's own defaults by
  `tools/build-kernel.sh <name>`. `dev` is the small configuration for the development guest.
- `series/` holds `main` exported as patches (`git format-patch base-v<version>..main`),
  refreshed at each milestone.

The tree itself is `linux/` at the top of the repository. It is a separate git repository,
created by `tools/fetch-kernel.sh` from the release tarball:

- tag `base-v<version>`: the release exactly as published;
- branch `main`: this project's work and the only permanent branch.

Parallel units use temporary `tmp/<unit>` branches from `main` in `.worktrees/<unit>`, each
built into its own output directory. The lead merges each unit into `main`, removes its worktree
and deletes the temporary branch:

```sh
git -C linux worktree add ../.worktrees/<unit> -b tmp/<unit> main
WL_KERNEL_SRC=$PWD/.worktrees/<unit> WL_KERNEL_OUT=$PWD/local/build/kernel-<unit> \
    sh tools/build-kernel.sh dev
```

Our code lives in `security/way/` and `drivers/way/`. Patches to existing files are kept few
and small.
