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
- The pinned kernel release (`linux-<version>.tar.xz` and kernel.org's `sha256sums.asc`), checked
  against `kernel/base.env`; inside, `WL_KERNEL_OFFLINE=1 sh tools/fetch-kernel.sh` checks it
  again. kernel.org is not reached from the VM.

Everything else (the Debian tool root, every builder guest's packages) is fetched inside by the
project's own scripts from the same snapshot. `tools/instance/fetch-image.sh` is not run inside:
it fetches the image's checksum list from the image's site.

The guests' network is QEMU's user network, as on every instance; what they fetch is held to the
snapshot by its signed, pinned indexes and digests, not by a network filter.

## Running it

Both runs are heavy guests and take the lane; run B also holds one of the two kernel build slots
for its whole run. Each refuses to start without nested virtualisation, a usable `/dev/kvm`, the
lane, or with the drive above 75%; run B is ended when the drive passes 85%.

```sh
# Run A (10-20 min): the layer debvm-host-<digest>, the record of every package and version.
flock -x local/locks/lane-heavy.lock prlimit --core=1:1 -- sh tools/debvm/make-vm.sh
# Run B (7-10 h): the demonstration of main.
flock -x local/locks/lane-heavy.lock prlimit --core=1:1 -- sh tools/debvm/demonstrate.sh
```

`--stage-only <new folder>` stages either payload without a guest. The layer is named by what
makes it (the package list, `provision.sh` and the base's pins): a change makes a new layer.

## The steps and the evidence

`steps.tsv` is the demonstration: one step a line, each run by `sh` in the checkout as the VM's
ordinary user, with nothing of this project set (only the assignments the documents give as part
of a command). `guest-demonstrate.sh` runs them in order, records each step's command, status,
time, verdict lines and log tail, trims the scratch disk after it, and goes on after a failure.

Evidence goes to `local/tmp/debvm/evidence/<layer>/`: `provision/` (run A: `packages.tsv` from
`dpkg-query -W`, `policy.txt`, `system.txt`, the console) and `demonstrate-<time>/` (run B:
`SUMMARY.txt`, `demo/steps.txt`, one folder a step, the package record again, compared with run
A's, the commit and the inputs' digests).

`sh tests/way-debvm/host-test.sh` checks the scripts, the lists and the input checks and stages
both payloads; it never boots a guest.
