# The kernel fork

- `base.env` names the upstream release (with its published hash) and the Rust toolchain.
- `configs/way-<name>.config` are fragments merged over the kernel's own defaults by
  `tools/build-kernel.sh <name>`. `dev` is the small configuration for the development guest.
  Every variant also merges `way-hardening.config` (the kernel self-protection a stock
  distribution kernel has); the product variants and those that boot their user space merge
  `way-product.config` too (no samples or test and injection facilities, UBSAN in trap mode
  with the bounds check only, and the defconfig debug options it lists; DEBUG_MEMORY_INIT and
  `/proc/config.gz` stay, as that file says). The product variants are `image`, `secureboot`
  and `release`; `instance` boots their user space with the same product exclusions.
  `auditquote-delay` and `sak` are guest test variants. They merge the product fragment for its
  other settings, then deliberately enable one test facility each with a named allowance;
  neither is a kernel accepted by the artifact check.
  `configs/product-test-options.tsv` is the single reasoned list of test and injection
  facilities to keep off. Each is named as not set in `way-product.config`, including symbols
  that a parent menu currently hides. The scan inspected prompted bool/tristate entries in
  testing and fault-injection menus, prompts and help in other x86-relevant Kconfig files,
  the project's patch series, and product configuration reviews. Names locate candidates;
  prompt, help and purpose decide inclusion. A facility with neutral or misleading Kconfig
  text, an unreviewed menu or an indirect select can escape; review Kconfig and resolved
  variants at each rebase.
  A fragment may change a value an earlier fragment set only with `# override: <why>` on the
  line directly above; any other change fails the build, naming the option and both fragments.
  The last fragment to name an option then decides, and the build refuses an option whose last
  value the configuration does not hold (lost to a dependency, or brought back by a select).
  The build also checks the resolved configuration against `product-test-options.tsv` whenever
  it merges the product fragment, identified by file identity. A test fragment after it may
  enable a listed option only with `# override: product-test-allow CONFIG_NAME: <why>` directly
  above that option. The build gate exempts exactly those named options and refuses any other
  listed option it finds on. The artifact check has no exemption, so a kernel built with a
  test fragment cannot enter a signed or published image.
  Values are compared as text, so a fragment must spell each value as Kconfig writes it in
  `.config`; when the texts differ the build refuses and names what `.config` holds. (The
  numbers tried kept their spelling, `200000` and `0X200000` for a hex option, and an invalid
  `018` for an integer became the default; Kconfig may normalise other values, such as escapes
  in strings.) `way-hardening.config` also names its dependants (what its requests change
  through defaults and selects); the build resolves the variant again in two scratch
  directories, with and without the fragment, and fails if a symbol changes that the fragment
  does not name. Before it compares anything it establishes that both resolutions happened:
  every step succeeded, each left a configuration Kconfig wrote, and the one with the fragment
  holds every value the fragments ask for and is byte for byte the output's own configuration.
  When the output's own configuration is not (the kernel tree or the toolchain changed since it
  was configured), the output is configured afresh and validated again. The check runs on every
  call except an `M=` build on an output the call did not configure. No step of the validation
  relies on the shell's exit-on-error: each is tested where it runs, each check prints a verdict
  that is required, and a check that read nothing fails (`tests/way-variants/selftest.sh` runs a
  failing, an empty and a truncated scratch resolution against the real script).
  Nothing after the validation may leave another configuration: make targets that configure or
  remove `.config` (`*config`, `mrproper`, `distclean`, `kselftest-merge`), make options and any
  assignment but `M=`, `V=` and `W=` are refused before anything runs, and so are `KCONFIG_*`,
  `KBUILD_DEFCONFIG`, `KBUILD_KCONFIG` and `KBUILD_OUTPUT` in the environment. If the final make
  still changes `.config` (Kbuild's syncconfig after a kernel or toolchain change), the changed
  symbols are named and the whole validation, the dependant check included, runs again on the
  new file; the build fails unless it passes.
  Every make the script runs, and `merge_config.sh`, gets an environment the script builds
  itself (`env -i`) from this list, each name with the value it has once the script has set its
  own; a name that is unset is left out: `PATH`, `HOME` (rustup's home, resolved), `TMPDIR`, `LANG`,
  `LC_ALL`; the toolchain from `env.sh` and `base.env`: `LD_LIBRARY_PATH`, `C_INCLUDE_PATH`,
  `LIBRARY_PATH`, `PKG_CONFIG_PATH`, `M4`, `BISON_PKGDATADIR`, `LIBCLANG_PATH`,
  `RUSTUP_TOOLCHAIN`, `RUSTUP_HOME`, `CARGO_HOME`; identity and reproducibility, set by the
  script: `KBUILD_BUILD_USER`, `KBUILD_BUILD_HOST`, `KBUILD_BUILD_VERSION`,
  `KBUILD_BUILD_TIMESTAMP`, `SOURCE_DATE_EPOCH`, `KCFLAGS`, `KCPPFLAGS`, `KRUSTFLAGS`. Nothing
  else inherited reaches Kbuild: `KBUILD_EXTMOD`, `CONFIG_` (merge_config.sh's prefix), an outer
  make's `MAKEFLAGS` or `MAKEFILES` and every other variable are ignored, not refused. The
  project's own `WL_*` variables are read by the script and not passed on.
  `KCFLAGS`, `KCPPFLAGS` and `KRUSTFLAGS` set by a caller are refused, not merged: the script
  sets them to its prefix maps (docs/interfaces/way-reprobuild.md, with the paths it refuses).
- **External modules** (`+<folder>` in `kernel/variants.conf`, `WL_KERNEL_MODULES`): a folder of
  the checkout with a Kbuild file is built after the kernel, in the same run, into
  `<output>/extmod/<folder>/` (with the default targets only; its tracked top-level files, a link
  refused); a guest build takes the folder from the commit, as it takes the kernel tree (a folder
  whose working tree differs from HEAD in any way, or whose commit holds a link, is refused), builds
  it in the builder guest and gives its modules back in the manifest; the record and the stamp
  name each folder by its git tree id at HEAD (the stamp also by how its working tree differs). The suites copy their module from there and compile nothing against an
  output; a variant without a module folder is built exactly as before (same manifest).
- **The guest build** (`WL_KERNEL_BUILDER=guest`, `tools/build-kernel-guest.sh`), the DEFAULT for
  every variant (`WL_KERNEL_BUILDER` unset is guest, `tools/kernel-builder.sh`); a build on this
  machine is the development mode only, asked for by name (`WL_KERNEL_BUILDER=host-development`:
  quick rebuilds, make targets, `--make`), whose output no image builder takes; `host` is refused.
  The image builders take only a guest build whose boot kernel chain passes the allowlist. Every
  place that boots or packs a kernel (boot.sh, run-instance.sh through `kernel_out`, mk-modules.sh,
  run-vm.sh, mk-initramfs.sh, the suites that read an output they boot) holds it to
  `tools/kernel-guest-verify.sh --boot`: the pinned image's own kernel, a guest build whose whole
  chain passes the allowlist; a build here is refused in every mode, the development mode too,
  before any folder or disk, so no run of a kernel built here exists. The development mode builds
  and checks a kernel here and boots none; a change is booted as a guest build. The
  same configuration is built in the Debian builder guest (`tools/guest/build-kernel.sh`) with
  Debian's tools from the pinned archive snapshot (`tools/instance/debian/archive-pins`), each at
  the exact version `tools/guest/kernel-tools.list` names, installed once into the builder's
  prepared disk (`tools/guest/kernel-tools.sh`, kept as `kbuild-<digest>.qcow2`); every build
  starts from that disk without a network, checks the tools, and builds on a sparse scratch disk
  of its own (`WL_KERNEL_GUEST_DISK`, default 40G), failing at once with less free space than
  `WL_KERNEL_GUEST_MIN_FREE_MB` (default 16000). The Rust compiler there is Debian's `rustc-web`
  (1.96 at the pin), not the default `rustc` (1.85.1): the Rust code of `drivers/way` calls
  `as_chunks`, which is stable from 1.88. The tree is rebuilt in the guest from the tracked inputs
  (the pinned tarball and `kernel/series`, checked against `kernel/series.tree` as
  `tools/check-series.sh` checks them); the tree the caller names must hold that very tree,
  committed and clean, and its commit's committer date is the build's source date. Inside the
  guest `tools/build-kernel.sh` runs with `WL_KERNEL_TOOLCHAIN=debian` (refused on any other
  system): every tool is the system's own, nothing of the tool root, and Kbuild is given
  `RUSTC`, `HOSTRUSTC` and `RUST_LIB_SRC` (the library sources, mapped to `/rust/library` in
  `KRUSTFLAGS`). Fragments from outside the checkout (a scratch's `signing.config`) are staged by
  content, and a file a fragment names relative to the output (`CONFIG_MODULE_SIG_KEY`) is put
  into the guest's output first. The results come back as files with a manifest of SHA-256
  digests (the files of `tools/guest/kernel-export.list` and every module), checked before they
  enter the output; `.way-guest-built` there records the pinned tools, the compilers, the
  fragments' digests and the scratch disk's free space. Such an output holds no configured build
  tree: a host build into it, and an external module build (`M=`) on it, are refused. `tools/kernel-variant.sh` gives it its own output (ending in `-guest`) and stamp.
  The guest takes one of the two build slots, not the guest lane, with at most 8 virtual CPUs.
  The kernel the builder guest itself boots is named by `WL_KERNEL_GUEST_BOOT` (an existing
  output, used as it is; never built from the guest path, which would wait for itself); the
  output's record names it: `boot-kernel host-built-bootstrap bzImage=<sha256>`, or `boot-kernel
  guest manifest=<sha256> via=(<its own boot line>)` once it has passed the shared check, or
  `boot-kernel debian-image image=<sha256> release=<release> bzImage=<sha256> initrd=<sha256>`
  for the chain's first builder with no kernel built on this machine: the pinned Debian image's
  own signed kernel and its initramfs, taken out of the image by
  `tools/instance/debian/image-kernel.sh` (`WL_KERNEL_GUEST_BOOT=$(sh
  tools/instance/debian/image-kernel.sh)`), checked by that script's `--verify` wherever the
  shared check runs, booted with `-initrd` and without a modules disk, and judged with the scope
  `kernel:debian-image`. A builder disk made under it says so in its record (`made-under`).
  It is the DEFAULT: with `WL_KERNEL_GUEST_BOOT` unset, `tools/build-kernel-guest.sh` (and the
  callers that hold the boot kernel first, `image/secureboot/build-kernel.sh` and
  `tools/release/build-test-image.sh`) and `tools/instance/prepare.sh` take it. Its release and
  the SHA-256 of the kernel and its initramfs are pinned in `tools/instance/debian/image.env`
  beside the image's own hashes. `WL_KERNEL_REQUIRE_GUEST_BOOT` defaults to 1 in the guest build
  and in `prepare.sh` (0 is asked for explicitly): the boot kernel's chain must then pass an
  ALLOWLIST over the whole chain (`tools/kernel-guest-verify.sh --chain`), before any guest
  starts and again on the output's record: exactly one `boot-kernel` line, made of `guest
  manifest=<sha256> via=(...)` links only, ending in the pinned `debian-image` link; a
  `host-built-bootstrap` link at any depth, a missing, unknown or malformed link, or a
  `debian-image` link with any other value is refused, the link named.
  The import empties the output, copies the files and runs the shared check,
  `tools/kernel-guest-verify.sh`: the record names the manifest's digest, every file is as the
  manifest lists it, no other file is there, the fragment list is the record's. The same check
  runs before any use of a guest build's output: `tools/kernel-out.sh` (after it has resolved and
  held the output), `tools/kernel-variant.sh`, `tools/instance/boot.sh`, `tools/run-vm.sh`,
  `tools/instance/prepare.sh` and `tools/instance/mk-modules.sh`; an output is judged by its
  resolved path and what it holds (a record, a manifest, a name ending in `-guest`), and a host
  build's output passes as before. The builder disk and the base disk it stands on are checked
  the same way against their records: `<disk>.record`, written when the builder disk is made, and
  `<base disk>.record` (the base disk is `WL_INSTANCE_BASE_DISK` of
  `tools/instance/debian/image.env`; its record also names the kernel its first boot ran under,
  `made-under`), written by `tools/instance/prepare.sh` when it makes the base or once later
  by `prepare.sh --record` for a base made before that record existed; the output's
  `builder-disk` line says which (`base-record=at-creation` or `base-record=after-the-fact`), and
  `sh tools/kernel-guest-verify.sh --show <output>` prints it. What these records do: they DETECT a
  change made after they were written. They do not authenticate: whoever can write both a file
  and its record can make them agree, as with any record kept on the same machine. The anchor
  is the caller that made the build, which records the digests of the output's record at that
  moment (the integration driver does) and compares them later. Eight test scripts take an
  output from `tools/kernel-variant.sh` or `WL_KERNEL_OUT` themselves and read from it besides
  booting it through a checked runner (`tests/way-tools/poweroff-warning.sh`, `guest-controls.sh`,
  `long-record.sh`, `real-warning.sh`, `hostile.sh`, `hostile-instance.sh`,
  `tests/way-redteam3/run-alg.sh`, `run-binfmt.sh`): on a standalone run of those, the tree's check
  is not in front of every read; the integration driver compares against its own record before
  every use.
  What the dependant check does not prove: it compares final configurations, so a future
  default of the hardening that a later fragment explicitly turns off has the same final value
  with and without the fragment and stays unseen.
  The scope of that guard: it exists to catch mistakes, such as a fragment that weakens an
  earlier one, a caller that passes a target or a variable that changes the configuration, or a
  kernel rebase that adds a dependant. It is not claimed against someone who sets out to defeat
  the build script, who can edit the script.
  A second check runs on the artifact, the kernel that is actually packed, signed or shipped.
  What it is for: a kernel that the kernel's own build produced without the options (a wrong
  variant, a stale output, a build that went around the guard) is refused before it is packed.
  It is not claimed against a kernel file crafted to deceive it (a decoy payload and a
  redirected setup header, say): whoever can craft the kernel file inside the build can as
  easily change the check, the fragments it reads, or the image after it. On the Secure Boot and
  release images, what stops a foreign kernel from booting is its signature, not this check; the
  standard image is a development image whose BIOS boot chain checks nothing, so there nothing
  stops one.
  `tools/product-kernel.py` reads the configuration embedded in the
  kernel file (`CONFIG_IKCONFIG`). Of an x86 bzImage, signed or not, it reads only the payload
  the setup header locates: the header's payload fields only when its boot protocol version has
  them (2.08 or later), and the payload only inside the protected-mode image the header
  declares. It decompresses that payload in memory (gzip, zstd, xz or lzma); the stream must
  end and use the payload to its end, followed at most by the four-byte size the kernel's build
  appends to every compression but gzip. Of an ELF image it reads the whole file; any other
  file, a UKI included, is refused. What it reads must hold
  exactly one configuration block, whose gzip stream ends where the block does, written by
  Kconfig and declaring each option once; anything else is refused with a sentence. It then
  refuses the kernel unless that configuration holds every option `way-hardening.config` (its
  dependants included) and `way-product.config` name, each with its value, read from the two
  fragments when it runs, naming the option, the value wanted and the value found. It also
  reads `product-test-options.tsv` and refuses an option there that the product fragment does
  not name off. The image build checks both the build output and extracted packed configuration
  against the same list. With
  `--extract` it prints that one verified configuration instead of checking it; `image/build.sh`
  and `tests/way-sak/image-guard.sh` read packed configurations that way (the kernel tree's
  `extract-ikconfig` writes temporary files into the host's `/tmp`). It runs wherever a kernel enters a
  product: in `image/build.sh` on the kernel it packs (the standard, agentic, Secure Boot and
  release images all go through it), in `image/secureboot/build-debian.sh` on the kernel signed in
  the builder guest, which replaces the packed one, and in `tools/release/resign-image.py` on the kernel it takes from
  the image it is given and re-signs. A UKI is checked once it is finished, with `--uki <uki>
  <kernel>`: its one `.linux` section must be byte for byte the kernel already checked for that
  image, which must pass. That runs in `image/secureboot/guest-signed.py` on both UKI slots of the
  Secure Boot image (`EFI/Linux/way.efi`, `way-previous.efi`), read from the finished disk, against
  the signed kernel `image/secureboot/build-debian.sh` checked (the release image is built from that
  image); in `tools/release/resign-image.py` on the release UKI around the kernel it re-signed; and on the
  test UKIs that stand for a product one (`tests/way-release/quote.sh` and `permissive.py`,
  `tests/way-secureboot/build-probes.sh`, `tests/way-auditquote/secureboot.sh` and
  `secureboot-replay.py`). Host test: `python3 tests/way-image/product_kernel_test.py`.
  A build of `tools/build-kernel.sh dev` outside `variants.conf` gets the hardening only when it
  names `way-hardening.config` in `WL_KERNEL_FRAGMENTS`.
- `series/` holds `main` exported as patches (`git format-patch base-v<version>..main`),
  refreshed at each milestone; every refresh ends with
  `python3 -B tools/patch-dates-utc.py kernel/series/*.patch`, which writes each patch's `Date:`
  header as the same instant in UTC (`--check` verifies it). `series.tree` names the tree those patches give on the release
  (`git -C linux rev-parse 'main^{tree}'`, written with each refresh); `sh tools/check-series.sh`
  unpacks the hash-checked release into scratch, applies the series and requires that tree,
  and, where `linux/` exists, that its `main` holds it too.

The tree itself is `linux/` at the top of the repository. It is a separate git repository,
created by `tools/fetch-kernel.sh` from the release tarball:

- tag `base-v<version>`: the release exactly as published;
- branch `main`: this project's work and the only permanent branch.

Parallel units use temporary `tmp/<unit>` branches from `main` in `.worktrees/<unit>`, each
built into its own output directory. The lead merges each unit into `main`, removes its worktree
and deletes the temporary branch. A unit branch's own commits are built on this machine, in the
development mode, which compiles and checks them and boots nothing:

```sh
git -C linux worktree add ../.worktrees/<unit> -b tmp/<unit> main
WL_KERNEL_BUILDER=host-development WL_KERNEL_SRC=$PWD/.worktrees/<unit> \
    sh tools/kernel-variant.sh <variant>      # local/build/kernel-<variant>-<unit>
```

A kernel a suite or an image boots is a guest build, and the builder guest builds only the tree
`kernel/series` gives on the release (`kernel/series.tree`; `tools/build-kernel-guest.sh` refuses
a tree `WL_KERNEL_SRC` holds that is another one, or that has changes or untracked files). So a
unit's kernel is booted once the checkout the build runs from carries the unit's series:
`series/` exported from `tmp/<unit>` and `series.tree` its tree, as the refresh above does for
`main`. Then, unchanged from the variant recipe:

```sh
WL_KERNEL_SRC=$PWD/.worktrees/<unit> sh tools/kernel-variant.sh <variant>
# local/build/kernel-<variant>-<unit>-guest
```

The suites boot named variants of `main`: `variants.conf` lists each variant's fragments, and
`sh tools/kernel-variant.sh <variant>` builds `linux/` into `local/build/kernel-<variant>-guest`
(in the Debian builder guest, the default; `local/build/kernel-<variant>` in the development
mode) unless the output's stamp is current. The stamp hashes the commit, `git diff HEAD`, the untracked files
under the tree, every fragment's contents, `tools/build-kernel.sh` and what it sources (`env.sh`,
`kernel/base.env`); a fragment newer than the output's `.config` also counts as a change. A build
script whose signing no stamp describes (the release build's) reports `always-build` and runs on
every request. A variant of another tree goes to
`local/build/kernel-<variant>-<tree directory>-guest` (without `-guest` in the development mode).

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
