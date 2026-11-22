# tests/way-kshutdown: a clean way down while devices are still in use

## Run

    sh tests/way-kshutdown/run.sh net [boots] [poweroff|reboot]           # WL_KSHUTDOWN_NAPI_TX=0|1
    sh tests/way-kshutdown/run.sh net-toggle [boots] [poweroff|reboot]    # WL_KSHUTDOWN_NAPI_TX=0|1
    sh tests/way-kshutdown/run.sh anchor [boots] [poweroff|reboot]
    sh tests/way-kshutdown/run.sh anchor-flood [boots] [poweroff|reboot]
    sh tests/way-kshutdown/run.sh anchor-stop [boots]
    sh tests/way-kshutdown/run.sh anchor-kill [boots]

Boots the small guest of `tools/run-vm.sh` (20 times by default; a count below 1 is refused) on
the `audit` variant (`kernel/variants.conf`: the dev variant with the kernel's virtual TPM
proxy, so that the anchor cases can run the TPM emulator inside the guest as `tests/way-audit`
does). Takes `WL_KERNEL_SRC`, or `WL_KERNEL_OUT` for a build that exists. Each boot has a time
limit (`WL_VM_SECONDS`: 90 s, 400 s for `anchor-stop`), and the way down a bound of its own,
from the guest's `going-down` line to the kernel's last line: 5 s (10 s for `anchor-kill`, which
waits for the module's warning first), and 260 s for
`anchor-stop`, whose TPM answers nothing (the TPM driver waits up to 120 s for a command under
way and up to 120 s for its own shutdown command, with or without the Way module).

What is judged, and why not by the hand-over: at the end of every other small-guest suite the
first process kills every program, hands the kernel log over and only then powers off
(`tools/guest/handover.c`). A device in use at the power-off needs a user that is still
running, and the TPM emulator is a program, so here the guest program (`guest/kshutdown.c`)
powers the guest off itself, from CPU0, while its load still runs on the other CPUs, as a
distribution's shutdown does. Before that it prints `WAY-KSHUTDOWN going-down ... t=` (while
the console takes no kernel message, so that none cuts it), opens the console for the kernel's
messages of priority 0 to 4 (`WAY-KSHUTDOWN console-open`), then prints every kernel record of
priority 0 to 4 made so far (`WAY-KSHUTDOWN early <P><record>`: none is wanted; a record made
between the two is on the console as well, so none is missed). From then to the kernel's own
last line (`reboot: Power down` or `reboot: Restarting system`) every kernel line on the console
is a warning or worse; a console line that a kernel line cut is split where the kernel line's
time stamp begins. For each boot:
- `judge.py` (under `prlimit --core=1:1`, as everything on the host that reads what a guest
  made) counts those lines by kind and measures the way down;
- `tools/judge-log.sh` judges the console's failure markers and those lines (as `<w>` records,
  the early ones with their priority) by the project's rules, splats included, under the
  scopes `tools/run-vm.sh` gives a small guest. Only what the case itself asserts on is kept
  from it: the TPM driver's lines in `anchor-stop`, and those and the module's in
  `anchor-kill`;
- the emulator's own exit status, kept by the `qemu-system-x86_64` that `run.sh` puts first on
  PATH (the emulator it resolved to an absolute path, quoted), must be 0.

A boot passes when the emulator ended with 0, `going-down` and the kernel's last line came,
within the bound, and the judge and the case's own counts find nothing. The run
passes when every boot did. `tools/run-vm.sh` finds no hand-over and judges every boot FAIL;
its verdict is not used. This suite has no entry in `tools/kernel-log.allow`. Once the runner
can judge a guest that powers itself off (its verdict rework), the suite moves onto the
runner's verdict, and the wrapper's status file, the call of `tools/judge-log.sh` here and the
`early` scan of the guest program are removed.

| Case | What it shows |
|---|---|
| `net` | The guest has one paravirtual network device (`virtio-net-pci`) with no network backend: the emulator's network core drops every frame it sends, inside the emulator process, which runs no relay and has no host network for it (the egress rule wants guests to reach nothing but the project's relay; this one reaches nothing). (On a hub with no other port the device would not do: the hub takes no frame then, and the transmit ring never completes.) `tools/run-vm.sh` has no option for a device, so the wrapper adds it. `test.sh` sets an address and a static neighbour; a sender on CPU1 sends UDP datagrams to it without a pause (at least 1000 must reach the device in a second, with no transmit error), and CPU0 powers off. Run in both TX modes of the driver (`WL_KSHUTDOWN_NAPI_TX`, set on the kernel command line; the boot must show the mode). Passes when no kernel line came: before patch 0055 the driver logs `net eth0: Unexpected TXQ (0) queue failure: -5` when a datagram meets the device the generic shutdown has broken; with 0055 alone a wake that raced the detach could still do so (patch 0057) |
| `net-toggle` | `net`, and two loops on CPU2 and CPU3 that switch the device's receive mode (promiscuous, all-multicast: control commands of the driver's rx mode work) and its link (down, up) without a pause while CPU0 powers off, by `SIOCSIFFLAGS` from the guest program itself (a loop of `ip` commands is no good: once the device is detached every command fails at once, and starting programs that fast fills the guest's memory with page tables waiting to be freed). Passes when the way down is within the bound and no kernel line came. The device's control queue is the emulator's own and always answers at once; a host that does not answer cannot be made with the emulator's options (the shutdown's only wait for the control queue is bounded, patch 0057) |
| `anchor` | The TPM emulator runs in the guest behind the virtual TPM proxy, and the chain is anchored. After 11 s (so that the module's limit, 100 records at once and 10 a second, is full), an appender on CPU1 keeps exactly one record waiting for the anchor: it appends the next as soon as the last is anchored, so the worker is never idle. After ten such anchors CPU0 powers off while the appender goes on. Passes when no kernel line came: before patch 0056 the worker meets the TPM the kernel has shut down and the module logs `audit chain: TPM register 13 could not be read (-5)` (or `extended`) |
| `anchor-flood` | 120 producers, 40 on each of CPU1 to CPU3, each under a uid of its own and so charged to an account of its own: each asks for records without the right to, and the module records every refusal its limit admits (12000 at once, 1200 a second), far more than the worker extends (about 500 a second). CPU0 powers off while they go on. Passes when the way down is within the bound and no kernel line came. With patch 0056 alone the way down never ends: its notifier waits for a worker that extends for as long as records come (patch 0058) |
| `anchor-stop` | The producers of `anchor-flood`; then the TPM emulator is stopped (it keeps its connection and answers nothing) and CPU0 powers off. Passes when the way down is within its bound and the module said nothing; the TPM driver's own lines about a TPM that does not answer are the case's |
| `anchor-kill` | The control: the appender of `anchor`, then the TPM emulator is killed during the run. The module must still warn (its line in the kernel log, the chain's state `ANCHOR_FAILING`), as it did before patch 0056; then the guest powers off. Passes when every boot shows the warning and went down |

Why it is deterministic: in `net` the sender keeps the device's transmit path busy, so the stack
calls the driver in the interval between the generic shutdown's break of the device and the
power-off on every boot unless the driver detached the network device first; in `anchor` a
record is waiting for the worker at every instant, so the worker's next TPM command after the
TPM's shutdown fails on every boot unless the module stopped extending before the devices were
shut down; in `anchor-flood` and `anchor-stop` records come faster than the worker extends at
every instant of the way down. With `reboot` the guest restarts instead (QEMU's `-no-reboot`
ends the run), through the same reboot notifiers and device shutdown.

Not covered by the network patches, and so not by these cases: an administrative change
already past the core's presence check when the shutdown starts (an open that enables the
driver's config reporting again; a VLAN or feature change that sends a control command after
the break, which then fails and says so).
