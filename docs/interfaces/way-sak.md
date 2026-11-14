# Way secure attention and private phrase

`way-sak` reserves **Ctrl+Alt+F10** on the QEMU virtio keyboard. Its receive
callback recognizes the chord before forwarding key events to the input core.
It consumes F10 while the chord is held and increments a read-only event on
`/dev/way-sak` (root, 0600). The root `way-sak` listener invokes a fixed
session-control action. If the consent card is active, that action activates
its existing VT 8 logind session. Otherwise it starts a dedicated VT 8 kiosk
that returns to the previously active seat session after five seconds. It
pauses the nominated desktop slice when that desktop is active. A stale card
session produces a trusted error screen. The same private phrase appears on
the trusted screens.

This placement is deliberate. Linux VT SAK is a terminal process-kill
facility, not a route to this graphical prompt. An evdev grab cannot stop the
virtio receive callback. A compositor, evdev writer and `/dev/uinput` device
feed the input core or user space and cannot call that callback; even a uinput
device that claims the same bus and key codes cannot raise `/dev/way-sak`.
The virtio keyboard is the trusted hardware boundary of this QEMU model.
Guest root, QEMU's controller and a compromised virtio driver remain trusted
or out of scope. A user with other physical keyboard models needs a reviewed
receive-path implementation for that driver before this claim applies there.

The first-boot wizard asks the person to choose and repeat a private phrase
of 8–40 printable ASCII characters before the two existing AI and agent
consent questions. It
stores the phrase as `/etc/way-prompt/indicator`, root-owned, group
`way-prompt`, mode 0640. The desktop user and confined agents cannot read it.
The kiosk client reads it directly from that file; the presenter does not send
it through the card protocol. A look-alike in the user's own session lacks the
phrase unless the person reveals it. The person should use Ctrl+Alt+F10 when
unsure, then compare the phrase and screen. Shoulder observation, a person
typing the phrase into an ordinary window, compromise of the privileged kiosk
account, and root compromise can reveal or defeat it. The phrase does not
authenticate a request or change either consent answer; the kernel ticket and
single-use token still govern execution.

The listener opens `/dev/way-sak` once; the kernel permits one reader and no
writer. The privileged helper serializes display transitions with a lock in
`/run/way-prompt`. Its no-card path uses the active seat session as its return
destination, including the greeter. It freezes the user's slice when the
nominated desktop is active, and thaws and restores the prior session on exit.
A stale card-session record is cleared and shown as a trusted error. The pending-card
path keeps the original prompt's nomination, 600 ms delay, verb noun and
explicit click rules. No requester-supplied session identifier or phrase is
accepted. On the image, the listener is a system service with only the fixed
root helper as its display action.

## Reproduce

Run from the outer repository with `TMPDIR` under `local/tmp/way-sak`,
`XDG_RUNTIME_DIR` and `DBUS_SESSION_BUS_ADDRESS` set as in `RULES.md`:

```sh
WL_KERNEL_SRC=$PWD/.worktrees/way-sak \
WL_KERNEL_OUT=$PWD/local/build/kernel-way-sak \
WL_KERNEL_FRAGMENTS="$PWD/kernel/configs/way-sak.config $PWD/tests/way-sak/kernel.config" WL_JOBS=8 \
    sh tools/build-kernel.sh dev
WL_KERNEL_SRC=$PWD/.worktrees/way-sak \
WL_KERNEL_OUT=$PWD/local/build/kernel-way-sak \
    sh tests/way-sak/run.sh
```

The unit test uses a throwaway overlay of the prepared `way-prompt` desktop
disk. A test-only fragment enables uinput; image and Secure Boot kernels leave
it unset. The guest-only helper sends the same chord through driver-backed
`/dev/uinput` and through an evdev write, and checks neither raises a kernel
attention record. The unconfined desktop user and a confined agent must also
fail to open uinput or read the phrase. A root-only test helper grabs the
virtio keyboard's evdev node during the physical gesture.
The outside controller sends Ctrl+Alt+F10 through QMP, which arrives as
virtio keyboard input despite the grab, and takes screenshots of the desktop,
no-card screen, restored desktop and real pending card. The existing prompt
regression separately shows an ordinary look-alike after the desktop returns. The
outside judge compares screenshot glyphs with the disposable phrase, checks
restoration and requires four kernel attention records. It also tests stale
card state and an inactive nominated desktop. No test secret is tracked.

The image build includes `kernel/configs/way-sak.config` and refuses a reused
kernel without built-in SAK or one with test-only uinput. The Secure Boot
kernel build includes the SAK fragment too. Both first-boot walks enter a disposable test
phrase while keeping the two original yes/no questions unchanged. The image
provisions the listener and kiosk before the first desktop login.
