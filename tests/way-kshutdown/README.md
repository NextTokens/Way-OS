# tests/way-kshutdown: a clean way down while devices are still in use

## Run

    sh tests/way-kshutdown/run.sh net [boots] [poweroff|reboot]
    sh tests/way-kshutdown/run.sh anchor [boots] [poweroff|reboot]
    sh tests/way-kshutdown/run.sh anchor-kill [boots]

Boots the small guest of `tools/run-vm.sh` (20 times by default) on the `audit` variant
(`kernel/variants.conf`: the dev variant with the kernel's virtual TPM proxy, so that the
anchor cases can run the TPM emulator inside the guest as `tests/way-audit` does). Takes
`WL_KERNEL_SRC`, or `WL_KERNEL_OUT` for a build that exists. Each boot has a time limit of 90 s
(`WL_VM_SECONDS`); a way down that hangs ends without the kernel's last line and fails the
boot.

What is judged, and why not by the hand-over: at the end of every other small-guest suite the
first process kills every program, hands the kernel log over and only then powers off
(`tools/guest/handover.c`). A device in use at the power-off needs a user that is still running,
so here the guest program (`guest/kshutdown.c`) powers the guest off itself, from CPU0, while its
load still runs on CPU1, as a distribution's shutdown does. Before that it prints every kernel
record of priority 0 to 4 made so far (`WAY-KSHUTDOWN early <record>`: none is wanted), opens the
console for the kernel's messages of priority 0 to 4, and prints `WAY-KSHUTDOWN going-down`.
From that line to the kernel's own last line (`reboot: Power down` or `reboot: Restarting
system`, printed at priority 0) every kernel line on the console is a warning or worse;
`judge.py` counts them (run under `prlimit --core=1:1`, as everything on the host that reads
what a guest made). `tools/run-vm.sh` finds no hand-over and judges every boot FAIL; its verdict
is not used. This suite has no entry in `tools/kernel-log.allow`.

| Case | What it shows |
|---|---|
| `net` | The guest has one paravirtual network device (`virtio-net-pci`) with no network backend: the emulator's network core drops every frame it sends, inside the emulator process, which runs no relay and has no host network for it (the egress rule wants guests to reach nothing but the project's relay; this one reaches nothing). (On a hub with no other port the device would not do: the hub takes no frame then, and the transmit ring never completes.) `tools/run-vm.sh` has no option for a device, so `run.sh` puts a `qemu-system-x86_64` first on PATH that adds it and runs the real one. `test.sh` sets an address and a static neighbour; a sender on CPU1 sends UDP datagrams to it without a pause (at least 1000 must reach the device in a second, with no transmit error), and CPU0 powers off. Passes when no kernel line came after `going-down`: before patch 0055 the driver logs `net eth0: Unexpected TXQ (0) queue failure: -5` when a datagram meets the device the generic shutdown has broken |
| `anchor` | The TPM emulator runs in the guest behind the virtual TPM proxy, and the chain is anchored. After 11 s (so that the module's limit, 100 records at once and 10 a second, is full), an appender on CPU1 keeps exactly one record waiting for the anchor: it appends the next as soon as the last is anchored, so the worker is never idle. After ten such anchors CPU0 powers off while the appender goes on. Passes when no kernel line came after `going-down`: before patch 0056 the worker meets the TPM the kernel has shut down and the module logs `audit chain: TPM register 13 could not be read (-5)` (or `extended`) |
| `anchor-kill` | The control: the same appender, then the TPM emulator is killed during the run. The module must still warn (its line in the kernel log, the chain's state `ANCHOR_FAILING`), as it did before patch 0056; then the guest powers off. Passes when every boot shows the warning and went down |

Why it is deterministic: in `net` the sender keeps the device's transmit path busy, so the stack
calls the driver in the interval between the generic shutdown's break of the device and the
power-off on every boot unless the driver detached the network device first; in `anchor` a
record is waiting for the worker at every instant, so the worker's next TPM command after the
TPM's shutdown fails on every boot unless the module stopped extending before the devices were
shut down. With `reboot` the guest restarts instead (QEMU's `-no-reboot` ends the run), through
the same reboot notifiers and device shutdown.
