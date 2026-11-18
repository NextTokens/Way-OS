# The kernel fork

- `base.env` names the upstream release (with its published hash) and the Rust toolchain.
- `configs/way-<name>.config` are fragments merged over the kernel's own defaults by
  `tools/build-kernel.sh <name>`. `dev` is the small configuration for the development guest.
  Every variant also merges `way-hardening.config` (the kernel self-protection a stock
  distribution kernel has); the product variants and those that boot their user space merge
  `way-product.config` too (no samples, test menu or `/proc/config.gz`, and the defconfig debug
  options it lists; DEBUG_MEMORY_INIT stays, as that file says).
  A fragment may change a value an earlier fragment set only with `# override: <why>` on the
  line directly above; any other change fails the build, naming the option and both fragments.
  The last fragment to name an option then decides, and the build refuses an option whose last
  value the configuration does not hold (lost to a dependency, or brought back by a select).
  Values are compared as text, so a fragment must spell each value as Kconfig writes it in
  `.config`; when the texts differ the build refuses and names what `.config` holds. (The
  numbers tried kept their spelling, `200000` and `0X200000` for a hex option, and an invalid
  `018` for an integer became the default; Kconfig may normalise other values, such as escapes
  in strings.) `way-hardening.config` also names its dependants (what its requests change
  through defaults and selects); the build resolves the variant again without the fragment and
  fails if a symbol changes that the fragment does not name. That check runs on every call
  except an `M=` build on an output the call did not configure.
  Nothing after the validation may leave another configuration: make targets that configure or
  remove `.config` (`*config`, `mrproper`, `distclean`, `kselftest-merge`), make options and any
  assignment but `M=`, `V=` and `W=` are refused before anything runs, and so are `KCONFIG_*`,
  `KBUILD_DEFCONFIG`, `KBUILD_KCONFIG` and `KBUILD_OUTPUT` in the environment. If the final make
  still changes `.config` (Kbuild's syncconfig after a kernel or toolchain change), the changed
  symbols are named and the whole validation, the dependant check included, runs again on the
  new file; the build fails unless it passes. What the dependant check does not prove: it
  compares final configurations, so a future default of the hardening that a later fragment
  explicitly turns off has the same final value with and without the fragment and stays unseen;
  and an existing output keeps the values its `.config` already records, so a default that a
  kernel rebase changes for such a symbol shows only in an output configured afresh. After a
  rebase the first build should still be from a fresh output.
  A build of `tools/build-kernel.sh dev` outside `variants.conf` gets the hardening only when it
  names `way-hardening.config` in `WL_KERNEL_FRAGMENTS`.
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

The suites boot named variants of `main`: `variants.conf` lists each variant's fragments, and
`sh tools/kernel-variant.sh <variant>` builds `linux/` into `local/build/kernel-<variant>` unless
the output's stamp is current. The stamp hashes the commit, `git diff HEAD`, the untracked files
under the tree, every fragment's contents, `tools/build-kernel.sh` and what it sources (`env.sh`,
`kernel/base.env`); a fragment newer than the output's `.config` also counts as a change. A build
script whose signing no stamp describes (the release build's) reports `always-build` and runs on
every request. A variant of another tree goes to
`local/build/kernel-<variant>-<tree directory>`.

Suites ask through `tools/kernel-out.sh` (`kernel_out <variant>`), which also holds
`<output>.lock` shared for as long as the suite runs. Every build, `--into` and `--make` of the
helper takes that lock exclusively and refuses above 85% disk, so nothing rebuilds or re-signs an
output a suite is using; a rebuild of an output the same run holds is refused rather than left
waiting for itself. A `WL_KERNEL_OUT` given to a suite is used as it is and must exist;
`WL_KERNEL_BUILD=1` asks to build the suite's variant into it. A run that re-signs its output
itself (the release build) owns it instead (`kernel_own`): it holds the lock exclusively for its
whole run and builds there without locking again. Lock order: a kernel output before the Secure
Boot keys of a scratch (`image/secureboot/keys.sh`), never after; asking for an output while
holding keys is refused. `sh tests/way-variants/selftest.sh` checks all of this with fake builds,
including two external module builds side by side through the real `tools/build-kernel.sh`.

Our code lives in `security/way/` and `drivers/way/`. Patches to existing files are kept few
and small.
