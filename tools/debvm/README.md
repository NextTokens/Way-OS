# The clean Debian 13 VM

A separate Debian 13 machine, made on a development machine without changing it, in which the
default build, tests and boot of every supported variant are shown: the standard, Secure Boot
and agentic images and the release test image, their kernels built in the builder guest, the walks
of each, and the host tools suite. It is the project's own instance (the pinned Debian cloud image,
`tools/instance/debian/image.env`, booted by `tools/instance/run-instance.sh` under the image's own
kernel), so the machine it runs on needs KVM with nested virtualisation and nothing else of this
project beyond what the instance runner needs.

## What goes into the VM

- The pinned cloud image, checked against both pinned digests before it is staged and again
  inside (`tools/instance/prepare.sh` there checks it once more).
- The Debian packages of `packages.list`, from the pinned snapshot only (the payload's package
  step, `tools/instance/debian/apt-snapshot.sh`: signed indexes, each pinned in
  `tools/instance/debian/archive-pins`), without recommends. Each line names the program it gives
  and a file that calls it; what the tool root or the builder guest supplies is not installed.
- A `git bundle` of `main` (one head, checked); the checkout inside is a clone of it, no network.
- The pinned kernel release (`linux-<version>.tar.xz`), checked against the digest
  `kernel/base.env` pins (no checksum list is staged or read); inside, `WL_KERNEL_OFFLINE=1 sh tools/fetch-kernel.sh` checks it
  again. kernel.org is not reached from the VM.

Everything else (the Debian tool root, every builder guest's packages) is fetched inside by the
project's own scripts from the same snapshot. `tools/instance/fetch-image.sh` is not run inside:
it fetches the image's checksum list from the image's site.

The guests' network is QEMU's user network, as on every instance; what they fetch is held to the
snapshot by its signed, pinned indexes and digests, not by a network filter.

Run B's VM has the invariant TSC (`WL_VM_INVTSC=1`, `tools/instance/boot.sh`): its kernel keeps
the TSC as its clock, so the guests its steps boot get a stable clock; without it each of them
warns "Unstable clock detected" and fails its judge. Those guests are nested, and the runner judges
them with the scope `nested:instance` as well (`tools/instance/run-instance.sh`, `instance_nested`); the VM's own boot is
judged with the word `debvm-vm`. `tools/kernel-log.allow` names what each brings, and nothing
else: for a nested guest the one record of its network card at power-off and, at most once, the
kernel's note that a timer interrupt took long (`hrtimer: interrupt took <n> ns`, seen in a builder
guest inside the VM: its processors are scheduled twice); for the VM's own boot the invariant TSC's
firmware line and, at most once, the same note (the VM's processors also run its own guests).

Run B's VM kernel also takes `no-kvmapf` (`WL_VM_APPEND`, set in `demonstrate.sh`): it accepts
no asynchronous page faults from the host, so a guest page the host has paged out stalls that
vCPU instead. Without it, a targeted run B on a host under memory pressure (its swap in use, host
suites beside the VM) ended with the VM's kernel panicking: "Host injected async #PF in kernel
mode". For the same reason run B refuses to start unless the host's MemAvailable is at least the
VM's memory (24576 MiB) and a margin of 8192 MiB, for the memory scope's headroom (3072 MiB:
QEMU itself, its disks' page cache) and the host's own work. Keep other heavy work off the
machine while run B runs.

## Running it

Both runs are heavy guests and take the lane; run B also holds one of the two kernel build slots
for its whole run. Each refuses to start without nested virtualisation, a usable `/dev/kvm`, the
lane, or with the drive above 75%; run B also without the VM's memory and its margin available
(below); run B is ended when the drive passes 85%.

```sh
# Run A (10-20 min): the layer debvm-host-<digest>, the record of every package and version.
flock -x local/locks/lane-heavy.lock prlimit --core=1:1 -- sh tools/debvm/make-vm.sh
# Run B (26-47 h, bounded at 60 h): the demonstration of main, 205 steps.
flock -x local/locks/lane-heavy.lock prlimit --core=1:1 -- sh tools/debvm/demonstrate.sh
```

`--stage-only <new folder>` stages either payload without a guest. The layer is named by what
makes it (the package list, `provision.sh` and the base's pins): a change makes a new layer.

A targeted run B looks into some steps without the day and a half of the whole list:

```sh
# The named steps and every step they need, in the list's order.
flock -x local/locks/lane-heavy.lock prlimit --core=1:1 -- sh tools/debvm/demonstrate.sh --steps image-walk,hook-measure
# Which steps that is, without a guest:
python3 -I -B tests/way-debvm/lists.py . --subset image-walk,hook-measure
```

What a step needs is what the order rules see it use (`tests/way-debvm/lists.py`, `needs`): the
two fetches (the tool root, the kernel source), the instance base disk when it builds a kernel or
boots a guest, the step that makes each layer it boots on and each image it uses, the earlier
steps that run the same suite script (a suite's modes build on each other), and, for a step that
takes the lane itself, the step that builds its kernel; and what those need. It errs toward more
steps. A need the rules cannot see (a kernel variant or a product named at run time) is not
found, and the step then fails with its own message, as it would alone. A name that is no step is
refused before anything is staged. A targeted run is never the demonstration: its payload names
the steps asked for (`subset`), and the VM's record (`demo/environment.txt`) and `SUMMARY.txt` say
`TARGETED`.

## The steps and the evidence

`steps.tsv` is the demonstration: one step a line, each run by `sh` in the checkout as the VM's
ordinary account, which run A makes (in group kvm, lingering) and records in the layer
(`/etc/way-debvm/account`). Run A names it for the layer, `wl` and eight hexadecimal digits from
the kernel's random source (`provision.sh`, `account_name`): no file of the project holds the
name, so the export's verifier (`tools/sanitize-verify.py`), which matches the account it runs as
as a word anywhere in what is published, finds none of the project's words in it, and an export
made in the VM is judged as on a development machine. It is not the base's own account `debian`: that name is a word of every
Debian image, and the image's leak scan (`tests/way-reprobuild/check.py`) refuses an account named
by the base. Run B refuses a layer without the record or one naming the base's account. For the
same reason run B gives the VM a host name made for the run, `wlvm-` and eight hexadecimal digits
from the kernel's random source, set on its running kernel before the first step, recorded in
`demo/environment.txt` and checked again at the end (`guest-demonstrate.sh`, `vm_hostname`): every
instance is named `way-instance` by its seed, and the publish check, the export's verifier and dry
run and the source check, which search what is published for the names of the machine they run
on, refuse a machine named as the project names its own guests (`tools/machine-names.py`). A name
made for the run is in no file, so they judge in the VM (`host-tools`) as on a development machine;
no other instance's name changes. Each step
runs with nothing of this project set (only the assignments the documents give as part
of a command). No step uses what a later step makes: the instance base disk before every step that
builds a kernel or boots a guest, a layer before a step that boots on it, an image before a step
that names its output, whether the command or a script it runs (however deep) makes or uses it
(`tests/way-debvm/lists.py`, the order). `guest-demonstrate.sh` runs them in order, records each step's command, status,
time, verdict lines and log tail, trims the scratch disk after it, and goes on after a failure.

Evidence goes to `local/tmp/debvm/evidence/<layer>/`: `provision/` (run A: `packages.tsv` from
`dpkg-query -W`, `policy.txt`, `system.txt`, the console) and `demonstrate-<time>/` (run B:
`SUMMARY.txt`, `demo/steps.txt`, one folder a step, the package record again, compared with run
A's, the commit and the inputs' digests, and `demo/record/`: the tool root fetched in the VM (its
five sections' MANIFEST files and SEALED with their digests, the fetch's summary), the builder's
record of each kernel built in the builder guest and the record of each prepared disk, kept after
every step).

For every step that FAILED, run B also brings back what the step left inside the VM, whose scratch
disk does not come back (`guest-demonstrate.sh`, `evidence`), in the step's folder:

- `vm-state.txt`: the VM when the step ended (load, memory, pressure, the disks, the largest
  processes) and the VM's own kernel messages since the step began: an out-of-memory kill in the
  VM, which takes a guest's QEMU away, is there; and how many other files the step changed.
- `vm.tar.gz`: one archive (the host's reader of the results disk takes plain files, 10000 in all)
  of the files under the checkout's `local/tmp` that the step made or changed and whose names are
  those of logs, consoles and records or of pictures: each guest's serial log and console (a
  builder guest's too, the run folder's records), what a payload saved (a desktop walk's
  screenshots and journal records), the suite's scratch and the step's `TMPDIR`; of `local/build`
  the logs; and the step's own log when it was too large for the results disk (`TAILS/step.log`).
  No disk, kernel, object or archive is taken. Never taken either: a file whose path or name
  suggests a secret (a folder `.ssh`, `.gnupg`, `gnupg`, `keys`, `secret(s)` or `private`; a name
  holding `credential`, `secret`, `token`, `key` or `private`, or ending `.pem`, `.p12`, `.pfx`,
  `.crt` or `.der`; an emulated TPM's state), whatever its extension, and a file whose content
  holds key material (`-----BEGIN`, `PRIVATE KEY`), looked for in the very copy that would be
  archived: each file is copied first at the bytes counted for it, and the archive is made from
  the copies.
- `vm-files.tsv`: each of those files with its bytes and what was done with it.

The caps keep the results disk bounded: 16 MiB a file (a longer text as its last 16 MiB under
`TAILS/`), 128 MiB of files a step before compression, the step's own log included (texts first,
then pictures, the smallest first), 1 MiB for `vm-state.txt` and 4 MiB for `vm-files.tsv` (each cut
at a line, saying so), and 3 GiB a run for every byte of every failed step's evidence, never
passed: each file counts against what is left before it is written, the archive is kept only whole
and beside its state and list, and the state and the list are cut to what is left (saying so) or
not written; the step's console line says which. `SUMMARY.txt` has an `EVIDENCE` line
for each failed step and their sum.

`sh tests/way-debvm/host-test.sh` checks the scripts, the lists and the input checks and stages
both payloads; it never boots a guest.

## Scope

The completion test is the default build, tests and boot of every supported variant in a clean
Debian 13 machine. So `steps.tsv` runs every suite, test and control that a document gives with a
command, each as given: the interface documents (`docs/interfaces/*.md`), the tests' READMEs and
a test script's own usage. The instance and its desktop layer come first, because the other
documents start from them; each unit's layer or build comes before its suites. A suite named by
several documents runs once. A document's `export WL_KERNEL_OUT=$(sh tools/kernel-variant.sh
<variant>)` line is not repeated: each suite picks that variant itself when `WL_KERNEL_OUT` is
unset (`tools/kernel-out.sh`, `kernel/variants.conf`). A negative control is a step: it passes
when the guard it controls catches the fault it plants. A heavy command whose document runs it
under the lane takes the VM's own lane; `tools/kernel-variant.sh` builds nothing under it, so
such a step comes after a step that built its kernel.

Every `tests/**` and `hosttests/**` script a document names is a step, is run by one (a suite
another step runs; the guest side of a suite, a `test.sh`, a probe or a payload file its runner
stages into the guest, runs with that suite), or is in the table below with its reason.

Left out, each with its reason:

| Document | Command | Why not a step |
|---|---|---|
| way-instance.md | `sh tools/instance/fetch-image.sh` | fetches the image's checksum list from the image's site, outside the snapshot; the pinned image is an input, checked against both pins |
| way-instance.md | `sh tools/instance/console.sh` | an interactive serial console, by hand |
| way-instance.md | `sh tools/build-kernel.sh dev` and `WL_KERNEL_OUT=...-<unit> sh tools/instance/run-instance.sh <payload>` | a template for a unit's own kernel and payload, with placeholders |
| way-image.md | `qemu-img create`, `python3 image/install.py`, `sh tools/instance/boot.sh way-image-console` | installing by hand and looking around on the console (`WL_INSTANCE_CONSOLE=1`); `tests/way-image/run.sh` installs and walks the image |
| way-engine.md | `sh tools/kernel-variant.sh --make "$WL_KERNEL_OUT" W=1 [CLIPPY=1] drivers/way/engine/` | a build tree on this machine, development only: `tools/kernel-variant.sh` refuses `--make` without `WL_KERNEL_BUILDER=host-development` |
| way-consent.md | `WL_KERNEL_OUT=$PWD/local/build/kernel-way-consent[-test] WL_KERNEL_FRAGMENTS=... sh tools/build-kernel.sh dev` | superseded on main: `tests/way-consent/run.sh` builds and boots the `dev` and `consent-test` variants itself; its three runs are steps |
| way-consent.md, way-sched.md | `WL_TEST_OUT=... sh tests/way-lsm/run.sh normal`, `... tests/way-audit/run.sh notpm`, `sh tests/way-consent/run.sh normal` | the same suites as the steps `lsm-normal`, `audit-notpm`, `consent-normal` |
| way-sched.md | `python3 tests/way-sched/summarize.py tests/way-sched/results/<log>` | reads a measurement recorded earlier; not a test of this build |
| way-prompt.md | `WL_INSTANCE_BASE=desktop WL_INSTANCE_COMMIT=way-prompt ... payloads/way-prompt-prepare` | the earlier base's one-step layer; on the Debian base the layer is made in two steps (`tests/way-prompt/provision-layer.sh`, its usage): the steps `prompt-layer` (into `way-prompt-cage`) and `prompt-provision-layer` |
| tests/way-redteam/README.md | `sh tests/way-redteam/run.sh suites` | the existing LSM, audit and consent suites: the steps `lsm-normal`, `audit-notpm`, `consent-normal` |
| tests/way-redteam2/README.md | `WL_RT2_GROUPS="wedge handoff" sh tests/way-redteam2/run.sh normal` | a subset of the step `redteam2-normal` |
| way-lsm.md, tests/way-redteam4/README.md | `sh tests/way-redteam4/run.sh routes` (and `audit`, `audit-cross`, one case each) | cases of the step `redteam4-all`, `sh tests/way-redteam4/run.sh all`, the README's command: all twelve, on the coverage variant |
| tests/way-redteam4/README.md | `sh tests/way-redteam4/build.sh` | the battery's earlier private build (`local/build/kernel-way-coverage`, the dev base and its fragment, made here by hand); the default path boots the `coverage` variant of `kernel/variants.conf`, the same fragments, built by `tools/kernel-variant.sh` (`tests/way-reprobuild/kernel_builder_test.py` runs build.sh only against a stand-in builder) |
| way-ask.md | `sh tests/way-ask/units-test.sh` | run by `tests/way-ask/serve_test.py` (line 1056), which the steps `ask-run` and `host-tools` run |
| way-secureboot.md, way-image.md | `sh tests/way-image/run.sh` once more, `sh image/build.sh` again | the steps `image-walk` and `image-build` |
| way-reprobuild.md | `sh tools/fetch-toolroot.sh` | the step `toolroot` |
| way-egress.md | `python3 -B tests/way-egress/host_test.py` | its document says `tests/way-tools/run.sh` runs it (step `host-tools`) |
| way-release.md | `WL_SECUREBOOT_SCRATCH=$PWD/local/tmp/way-releasekeys/<fresh name>` | a name to choose; `tests/way-release/all.sh` takes `local/tmp/way-releasekeys/build` by default (`tools/release/common.sh`) |
