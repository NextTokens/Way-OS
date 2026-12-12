# Way-OS

Way-OS is an experimental Debian 13 system for x86-64 virtual machines. It adds
a Linux security module that enforces an agent’s permissions, a trusted screen
for approving specific actions, and an audit trail for checking what happened.
The kernel also manages memory for model data and can run small integer models.
In the terminal assistant, describe a task in your own words. Your configured
provider proposes shell commands that you can review, edit or decline before the
guest runs them. [Terminal assistant guide](docs/preview-guide.md#work-on-a-task-in-terminal)

The source and guest still use the working name **WayLinux**.

**Alpha status.** Development images have booted and been tested in QEMU/KVM.
There is no public preview disk, stable release, supported hardware install or
in-place update. The test-signed images use development keys.
[Verified results](docs/STATUS.md) · [Known limits](docs/LIMITATIONS.md) · [Release roadmap](docs/ROADMAP.md)

- **Build from source.** Start with the [host requirements](#what-a-machine-needs)
  and [first guest](#to-a-first-passing-guest). To build the desktop disk, follow
  the [standard image recipe](docs/interfaces/way-image.md#build-install-and-run).
- **Already have a test-signed bundle?** [Verify and boot the VM](docs/preview-vm.md),
  then follow the [first-use guide](docs/preview-guide.md).
- **Contribute or report an issue.** See [Contributing](CONTRIBUTING.md) for ordinary
  changes and [Security](SECURITY.md) for a private disclosure route.

**The base distribution is *Debian* 13, and it is the only one supported** (decision 10). The
test instance (`tools/instance/debian/`, `docs/interfaces/way-instance.md`, "Bases"), the kernel
builder guest, the host tool root (`tools/fetch-toolroot.sh`), the standard, Secure Boot, agentic
and release test images and their package lists (`image/packages/debian/`,
`docs/interfaces/way-image.md`, "The Debian base") and the brand's packaging (`brand/`) use
*Debian* 13 alone; the old base, Ubuntu 26.04 LTS, has left the build: the base selector
(`tools/instance/base.sh`) and every image builder refuse it. This project is not affiliated
with *Debian*, and *Debian* does not endorse it; *Debian* is a registered trademark owned by
Software in the Public Interest, Inc.
`waylinux`, and "WayLinux" in the brand, are a working name; the public name is not chosen yet
(decision 13).

WayLinux is independent of the *Debian* project and has no sponsorship or endorsement from it.
Software in the Public Interest, Inc. owns the registered *Debian* trademark.
[Debian trademark policy](https://www.debian.org/trademark)

**What the move to *Debian* still needs: its final verification.** Two runs are pending: one
integration run of every suite, walk and red-team battery on a recorded commit, and a
demonstration of the default build, tests and boots of every supported variant in a clean
*Debian* 13 virtual machine (`tools/debvm/README.md`). Until both have passed, nothing here claims
the move is complete, and a result this tree states as shown on the old base is not yet claimed
for *Debian*. No image is offered for download: downloadable images wait for that verified build
(decision 14). The hosted checks (`.github/workflows/host.yml`, [Hosted checks](#hosted-checks) below) run
their jobs in a digest-pinned *Debian* 13 container and are dormant until the clean *Debian* 13
demonstration, when decision 23 activates them.

**What in the tree still refers to the old base**, and why it stays (decision 14):

- **Its record.** The verdict files of the test runs on it whose screenshots the tree held, kept as
  history under `tests/*/evidence/`. Those screenshots have left the tip, and the published history
  holds no version of them in any commit (decision 14, `docs/HISTORY.md`). The
  screenshots now under `tests/*/evidence/debian13/` were taken on *Debian* 13. The baseline record
  `docs/review/baseline-earlier-base.md` and its table say what held on it, case by case: the
  reference the build based on *Debian* is compared against (decision 15). The decision records
  (`docs/DECISIONS.md`), the other review records under `docs/review/`, the dated rows and wave
  entries of `docs/STATUS.md`, and passages of the interface documents under `docs/interfaces/`
  that are marked as that base's record results as they were.
- **Refusals, and the checks that keep it out.** The base selector, every image builder and the
  brand tool (`brand/brand.py`) refuse it. The brand and package checks (`image/brand-check.py`,
  `image/packages/check.py`), the boot checks and the image scans name its packages, marks,
  loader folders and boot entries in order to fail on them; the guard on tracked fetches
  (`tools/check-base-sources.py` and its `tools/base-source-*.tsv` rows) names its vendor's sites
  in order to refuse them; their host tests carry those names as fixtures. Each place where code
  names the old base as a word or a value of its own is listed with its role in
  `tests/way-tools/earlier-base-sites.tsv`, and a host case keeps that list exact
  (`tests/way-tools/base_sites.py`, whose header says what it cannot see).
- **The retired paths are removed.** `tools/preview/package`, `tools/release/resign-image.py` and
  `tools/release/ship-enrolment.py` refuse a non-Debian selector and write shipped images in the
  builder guest. Their earlier-base branches have left the tree.
- **Notices, comments and measurements.** The trademark notice in `docs/TRADEMARKS.md`; comments
  that say how a behaviour on *Debian* differs from the old base's; and measurements recorded
  beside *Debian*'s (`tools/linkpolicy.shape` and `docs/interfaces/way-linkpolicy.md` name the
  Ubuntu compiler of the build machine they were first derived on).
- **The hosted runner.** The jobs of `.github/workflows/host.yml` name the runner's own system
  (`runs-on`), which only starts their *Debian* 13 container; the runner's system is
  infrastructure (decision 23).

## For readers outside the project

### What it is

The fork adds a Linux security module, `way`, and the services around it. An AI agent runs
as a *principal* the kernel knows, with rights the kernel enforces; an action that needs a
person's approval raises a consent card on a trusted screen that applications cannot
imitate, and the approval comes back as a single-use token the kernel checks; every decision is recorded in a
hash-chained audit trail that can be anchored in a TPM quote. Models are resources the kernel
holds, meters and audits, and small learned policies run inside the kernel on an integer
engine. `docs/PLAN.md` explains the design; `docs/interfaces/` holds the contract of each part.

### What it is not yet

The governance work is mature inside virtual machines: the security module, consent, the
audit chain, the decision core, the engine and the model store are merged, and five red-team
batteries attack them: they are run by hand before a change to the kernel or its tests is
merged and at each integration of a batch of changes (the automatic checks run no guest).
The product kernel targets virtual machines. A test-signed engineering image reached the
graphical desktop on first and returning boots. Hardware installation and in-place upgrades
remain future work. The owner tested live OpenAI replies in Ask Way and the `ai` command on an
engineering VM.
Provider replies are labelled `[AI MODEL/UNVALIDATED]`. Automated provider tests use a local stand-in. Do not install it on a machine you rely on. `docs/ROADMAP.md` lists what
stands between today and a first release. The security model (who acts, which boundaries the
kernel and the services enforce, what each one does not promise, and what the preview must not
be relied on for) is the [security model](docs/SECURITY-MODEL.md). What the system does not protect is stated plainly
in `docs/LIMITATIONS.md`; the security review records are indexed in `docs/review/README.md`;
and the [security policy](SECURITY.md) explains how to reach a maintainer privately.

### What a machine needs

- **x86-64 Linux with KVM**, with `/dev/kvm` writable by your ordinary user. Nothing here
  needs root and nothing is installed: the forked kernel runs only in QEMU guests. Do not boot
  it on the machine you build on.
- **The build tool root.** `tools/fetch-toolroot.sh` fetches named Debian packages from
  pinned, signed snapshot indexes and unpacks them under `local/toolroot-debian`; nothing
  is installed on the development machine. This is the default selected by `env.sh`.
  Build steps put `tools/toolroot-bin` first in PATH, so C and Rust compilers come from
  that root, and nothing goes to the machine's compiler (`docs/DECISIONS.md`, decision 22):
  a link the tool root cannot make, such as one naming a sanitizer whose runtime it does not
  carry (it carries address and undefined), is refused with a message, and `WL_HOST_LINK` is
  no longer honoured (set, it is refused).
- **Programs the scripts call but do not fetch:** `git`, `curl`, `tar` and `xz`, `make`,
  `python3` with the `cryptography` module (release tests), `qemu-system-x86_64` and
  `qemu-img`, `swtpm` and `sbsign` (release tests). The selected tool root supplies
  the static BusyBox and build compilers.
- **Disk and time.** About 1 GB of downloads (the kernel release, 162 MB; the packages; the
  distribution's cloud image for the instance suites, about 800 MB), 2.1 GB for the kernel
  tree, about 6 GiB for each kernel build output and 3.3 GiB for each image. Some jobs stop
  above 85% disk use. A kernel build with 8 jobs took 4 to 5 minutes on the development
  machine (`docs/interfaces/way-instance.md`, "Measured"). Guests take 2 GiB of memory each by default.

### To a first passing guest

Clone the canonical repository and run these commands as an ordinary user on the
host described above. The last command boots a small development guest.

```sh
git clone https://github.com/NextTokens/Way-OS.git
cd Way-OS
sh tools/fetch-toolroot.sh          # build tools, unpacked under local/ (no root)
python3 tools/materialize-kernel.py # the pinned kernel checkout and commit, under linux/
sh tools/instance/fetch-image.sh    # the pinned Debian 13 cloud image, verified
sh tools/instance/prepare.sh        # its base disk, under the image's own kernel: the kernel
                                    # builder guest starts from it
sh tests/way-lsm/run.sh normal      # builds the dev kernel in the builder guest, boots a guest,
                                    # judges it
```

The last command passes when it prints `run-vm: PASS`. The exit status of `tools/run-vm.sh` is its verdict of
record: 0 for a pass, and only then. Once its run's folder exists, four rules hold. A: every signal that
would end it, by number, gives the FAIL and the clean-up (`tools/run-session.sh` names the ones that cannot,
KILL, STOP, 32 and 33, and why). B: every process of the run is in one session the runner makes, the clean-up
stops that session whole, and the runner returns only when it is empty. C: why a run failed is in the
record `<run>/reasons`, fixed codes only the runner writes (`tools/run-reasons.sh`; the judge hands its
failing rules over by identifier); nothing the guest prints is evidence of it. D: one deadline bounds every
wait, the guest's time limit plus stated bounds, its own output included. Its last line is its verdict,
`run-vm: PASS (<log>)` on standard output or `run-vm: FAIL, see <log>` on standard error; no line can be
promised on an output that is closed or full (the status still says FAIL). A refusal before a run exists (no
kernel, no initramfs, no KVM, no folder) gives its reason and status 2. A caller reads the runner through
`tools/run-vm-verdict.sh`: the status, the last line, and the record's codes, which a negative case names
exactly. To reproduce the public kernel checkout from a fresh clone,
`python3 tools/materialize-kernel.py` imports the hash-checked upstream tarball,
applies the public mail patches with their author credits, and checks both `kernel/series.tree`
and `kernel/series.commit`. The release import and patch committer use a project placeholder
and the UTC timestamp in `kernel/series.epoch`. When built from this checkout, the
guest and image builders use its exact Git commit and timestamp for reproducible
build inputs. The Debian builder replays the same materializer inside its guest.
Check the recorded guest source with
`sh tools/kernel-guest-verify.sh --commit "$(cat kernel/series.commit)" OUTPUT`.
To use another empty directory, pass
`--into DIR` and set `WL_KERNEL_SRC` to that directory for the build. With the pinned tarball
already cached, `WL_KERNEL_OFFLINE=1` works offline. `sh tools/check-series.sh` continues to
check the patched content tree on its own. The other suites are the `run.sh` of each
`tests/way-<area>/`; heavy ones (instance, image and desktop walks) are described in their
interface documents. For a guest of your own: `sh tools/kernel-variant.sh dev` (built in the
Debian builder guest, `kernel/README.md`), then `sh tools/mk-initramfs.sh` (a BusyBox guest;
`WL_GUEST_PAYLOAD` adds a test) and `sh tools/run-vm.sh`.

### Hosted checks

`.github/workflows/host.yml` holds the hosted checks, with read-only access and no secrets.
The sanitized source history is pushed, but GitHub Actions is switched off on the repository, so
the workflow has not run there. It is **dormant**: it runs on no push and
no pull request until decision 23 activates it, after the clean *Debian* 13 demonstration, and the
jobs that ran directly on the runner's own system are gone. Its jobs run in a digest-pinned
*Debian* 13 container with the compilers of decision 22 (decision 23); the digest is recorded at
activation, so until then not even a job started by hand can begin. Activation is one reviewed
commit, as the workflow's header says: record the image digest in its four `image:` lines (one
value), replace the line `on: [workflow_dispatch]` with
`on: [push, pull_request, workflow_dispatch]`, and renew the workflow's row in
`tools/base-source-configs.tsv`.

Every job runs in the one container (`docker.io/library/debian:trixie@sha256:<digest>`). The
hosted runner's own system (`runs-on: ubuntu-24.04`) is infrastructure: it starts the container
and carries the workspace; nothing of it compiles, links or checks the tree. In the container,
`sh tools/ci/container.sh setup` makes the snapshot of `tools/instance/debian/archive-pins` the
only package source (each signed index checked against its pinned digest), installs the clean
*Debian* 13 VM's packages (`tools/debvm/packages.list`) and `tools/ci/packages.list`, and makes the
ordinary account every check runs as. The compilers are the tool root's, fetched from the same
pins by `sh tools/fetch-toolroot.sh` (decision 22); there is no rustup and no compiler of the
image or the runner. The jobs:

- `publish`: the publish check over every blob and commit record of the pushed history
  (`sh tools/publish-check.sh --history HEAD`; the pushed repository carries only the sanitized
  export, decisions 1 and 14, so that is the history it judges) and its cases, the sanitized export's cases, the workflow check (`python3 -B tools/check-workflows.py`
  and `tests/way-tools/ci_workflow_test.py`), the tracked source guard in its normal and strict
  modes, and SPDX coverage;
- `static`: the host tests that need no kernel tree (the development guard, the image walk's
  judges, the red-team judges and lists, the unit start-up order, release key retirement, the
  kernel-variant self-test);
- `kernel`: `sh tools/check-series.sh --into linux` (the release fetched from kernel.org and
  hash-checked), the audit verifier's names, and the Rust host tests of consent, decide, engine
  and store with clippy, with the tool root's Rust;
- `tools`: the host tools suite, `sh tests/way-tools/run.sh`, on the kernel tree the series
  rebuilds; the container is given the runner's `/dev/kvm`, which the suite's stand-in runners
  check as the real ones do (they boot nothing).

Until activation `host.yml` is the only workflow file, and it runs on `workflow_dispatch` alone.
The one action it uses, and the only one activation may use, is `actions/checkout` pinned by the
commit its header names. `python3 -B tools/check-workflows.py` refuses a job outside the
container, an Ubuntu or unpinned image, an active workflow without the digest, any other workflow
file or any trigger but `workflow_dispatch` while the digest is the placeholder, rustup, an APT or
download command in a step, any step command it does not list by its exact text (it fails closed:
a new check needs a reviewed line in the checker), any environment but the exact pairs it lists
(none in a step or the container), any `${{ }}` expression, any key it does not list (services,
outputs, conditions, step shells, job defaults, container volumes), any action but that one
checkout, and any use of secrets. These host tests need the tool root or more and are not in the workflow
yet:

| Host test | What it needs |
|---|---|
| `sh tests/way-redteam/host-test.sh`, `sh tests/way-redteam2/host-test.sh` | the same `/dev/kvm` check in their end-to-end runner case |
| `python3 tests/way-reprobuild/selftest.py`, `python3 tests/way-qcow2repro/selftest.py` | e2fsprogs and mtools from the tool root, `qemu-img` |
| `python3 tests/way-image/product_kernel_test.py` | `ukify` from the tool root |
| `python3 tests/way-release/gate-test.py`, `audit-test.py` | `sbsign` |
| `sh tests/way-auditlog/host.sh`, `host-regressions.sh`; `sh tests/way-agentic/host.sh`, `host-regressions.sh` | static crypto, compression and entropy libraries from the tool root |
| `sh tests/way-linkpolicy/run.sh` | builds every program row through its recipe: the tool root's static crypto libraries and its PAM and curl folders, and the kernel tree's interface headers |

Nothing in the workflow boots a guest. The guest gates are run by hand on a machine with KVM,
before a change to the kernel or its tests is merged and at each integration:

- the suites of the area a change touches, `sh tests/way-<area>/run.sh`;
- for every kernel change: `sh tests/way-lsm/run.sh normal`, `sh tests/way-audit/run.sh notpm`,
  `sh tests/way-consent/run.sh normal`;
- the red-team batteries: `sh tests/way-redteam/run-rt.sh normal`,
  `sh tests/way-redteam2/run.sh normal`, the `run*.sh` probes of `tests/way-redteam3/`,
  `sh tests/way-redteam4/run.sh all`, `sh tests/way-redteam5/run.sh <mode>` (their READMEs and
  scripts say what each needs).

Each guest boot is judged by `tools/judge-boot.sh` with the lists in `tools/judge-log.sh`.

## Rules for anyone working here

- **The hosting machine is never touched.** No root, no installs, no kernel modules or BPF
  programs loaded on it. The fork is built as an ordinary user and runs only in virtual
  machines. `.claude/hooks/guard.py` refuses the common mistakes.
- Everything stays inside this folder. `local/` and `linux/` are untracked working areas.
- The kernel tree in `linux/` is its own git repository. Its permanent branch is `main`;
  unit branches under `tmp/` are merged into it and removed.

## Layout

| Path | What |
|---|---|
| `docs/PLAN.md` | The plan: what the system is and why it is built this way |
| `docs/ROADMAP.md` | The road to the first release: goals, stages and their exit conditions |
| `docs/STATUS.md` | Where the work stands |
| `docs/DECISIONS.md` | Decisions the owner has taken about publication and the first release |
| `SECURITY.md` | How to report a security problem, what is supported, what to expect |
| `docs/SECURITY-MODEL.md` | The security model: actors, boundaries, what each promises and does not |
| `docs/LIMITATIONS.md` | What the system does not protect and does not yet claim |
| [docs/preview-vm.md](docs/preview-vm.md) | Verify a preview bundle and run a fresh VM on a host |
| [docs/preview-guide.md](docs/preview-guide.md) | First use: login, AI, consent and audit verification |
| [docs/PRIVACY.md](docs/PRIVACY.md) | Preview data flows, local records and network behaviour |
| [docs/preview-recovery.md](docs/preview-recovery.md) | Host-side recovery and its limits |
| `docs/review/` | The security review records and their index |
| `kernel/` | Base release, configuration fragments, exported patch series |
| `tools/` | Fetch, build and guest scripts |
| `linux/` | The kernel tree (untracked; its own repository) |
| `local/` | Tool root, downloads, build output, scratch (untracked) |

## Licence

The kernel as a whole is GPL-2.0-only. The scheduler BPF programs and loader
are also GPL-2.0-only. Separate project-owned user-space code is
GPL-3.0-or-later where eligible. Imported assets and third-party material
keep their own terms. See [the component table](docs/LICENSING.md) and
[provenance inventory](docs/PROVENANCE.md) before reusing a component. The
[service interface headers](docs/LICENSING.md) use Apache-2.0. The project
currently reserves rights to its [brand artwork](brand/README.md). See also
[COPYING](COPYING), [licence texts](LICENSES/) and [notices](NOTICE).
