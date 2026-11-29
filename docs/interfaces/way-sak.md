# Way secure attention and private phrase

Both trusted screens say that a set private phrase appears on the system's
screen and a screen missing it is not the system's. They explain that
Ctrl+Alt+F10 on a supported keyboard brings the real screen from anywhere.
Approvals and phrase changes never ask for your password or phrase in a
desktop window. Phrase changes happen only on the attention screen after that key, without
asking for the old phrase. When the phrase is unset, the attention screen
explains what will appear once it is set and cards remain unavailable.

Before either kiosk returns to the desktop, its last frame says, “Trusted
screen closing. Next is your ordinary desktop; it cannot speak for the system.”
The root helper holds this frame for 1.5 seconds before thawing and activating
the desktop, waiting for it to report active, then stopping the kiosk. The
notice is advice on the trusted screen, not a way to stop a desktop program
from drawing an imitation. A careless holder can still give a password and
new phrase to an imitation after return; `lookalike-phrase-harvest` stays OPEN
for that user-dependent limit.

`way-sak` reserves **Ctrl+Alt+F10** on the QEMU virtio keyboard. Its receive
callback recognizes the chord before forwarding key events to the input core.
It consumes F10 while the chord is held and increments a read-only event on
`/dev/way-sak` (root, 0600). The root `way-sak` listener invokes a fixed
session-control action. If the consent card is active, that action activates
its existing VT 8 logind session. Otherwise it starts a dedicated VT 8 kiosk
that normally returns to the previously active seat session after five seconds;
opening the phrase editor holds the screen until its request completes or the
kiosk deadline expires. It
pauses the nominated desktop slice when that desktop is active. A stale card
session produces a trusted error screen. Once set, the same private phrase
appears on the trusted screens.

This placement is deliberate. Linux VT SAK is a terminal process-kill
facility, not a route to this graphical prompt. An evdev grab cannot stop the
virtio receive callback. A compositor, evdev writer and `/dev/uinput` device
feed the input core or user space and cannot call that callback; even a uinput
device that claims the same bus and key codes cannot raise `/dev/way-sak`.
The virtio keyboard is the trusted hardware boundary of this QEMU model.
Guest root, QEMU's controller and a compromised virtio driver remain trusted
or out of scope. A user with other physical keyboard models needs a reviewed
receive-path implementation for that driver before this claim applies there.

The installed image starts with no phrase. After login, the holder presses
Ctrl+Alt+F10 and sets 8–40 printable ASCII characters on the trusted no-card
screen. At least one character must be non-space; internal spaces are valid.
The screen requires the current login password both for the first set
and for every change; the root verifier uses PAM in its own bounded service.
An added account must first change its expired initial password in GDM. Set a
first phrase only on a trusted screen that you opened yourself with Ctrl+Alt+F10;
the phrase is not a secret if it is entered into a look-alike desktop window.
The desktop and agents cannot traverse the private phrase socket directory.
The phrase is stored per uid under `/etc/way-prompt/indicators/`, root-owned,
group `way-prompt`, mode 0640. The root helper copies only the active uid's
phrase to `/run/way-prompt/indicator` behind the root:way-prompt 0710
directory. Without a phrase, cards
are denied and the attention screen says “No phrase set. Do not approve.”
Without a holder-chosen phrase, a card has no private indicator to compare
against a desktop look-alike. A phrase that exists but cannot be read is shown
as unavailable; a slow or failed verifier leaves the trusted screen available
with its editor disabled for that gesture.
The older standalone SAK fixture still installs a disposable phrase at
`/etc/way-prompt/indicator` to exercise its original glyph checks. A look-alike
in the user's own session lacks the phrase unless the person reveals it. The
person should use Ctrl+Alt+F10 when
unsure, then compare the phrase and screen. Shoulder observation, a person
typing the phrase into an ordinary window, compromise of the privileged kiosk
account, and root compromise can reveal or defeat it. The phrase does not
authenticate a request or change either consent answer; the kernel ticket and
single-use token still govern execution.

The attention screen runs the same X-disabled Cage invocation as the card. Its
unit has a separate uid-61200-owned 0700 runtime at
`/run/way-prompt-attention`, a private network namespace for abstract UNIX
sockets, private `/tmp` and IPC, and the same address-family, home, system,
kernel and capability restrictions. The Wayland socket and Cage's
unconditionally advertised Xwayland-shell, screen-copy, dmabuf, virtual-input,
output-management and gamma-control globals can be reached by uid 61200 and
root, not by an ordinary login uid. Logind still uses the pathname system
bus, and the display still needs DRM and input devices.

Before the fix, the attention kiosk was probed during its real no-card screen
in a QEMU guest. It owned pathname and abstract X listeners on display `:2`;
an ordinary uid connected to the abstract listener, but `XOpenDisplay` failed
while the kiosk-uid control succeeded. This stopped ordinary-user window
mapping, reading the phrase's pixels and X keyboard access at authentication;
those effects were not demonstrated. The live `tests/way-sak/run.sh` regression
now checks for no X process or listener and proves the Wayland runtime and
abstract namespace isolation with positive controls.

The listener opens `/dev/way-sak` once; the kernel permits one reader and no
writer. The privileged helper serializes display transitions with a lock in
`/run/way-prompt`. Its no-card path uses the active seat session as its return
destination, including the greeter. It freezes the user's slice when the
nominated desktop is active, and thaws and restores the prior session on exit.
A single `awk` process selects the highest numeric logind kiosk session ID;
the trusted switch path no longer starts the threaded `sort -V | tail` tools.
The SAK fixture measured `way-sak.service`'s cgroup at `pids.peak=7` and
`memory.peak=4,952,064` bytes after its full walk. That fixture has no phrase
verifier binary. The installed-image phrase walk held the real editor open past
the five-second baseline, exercising the one-second `systemctl show` polling
inside this cgroup; its peak was `pids.peak=6` and
`memory.peak=11,120,640` bytes. Across these paths, `TasksMax=16` leaves at
least nine task slots and `MemoryMax=16M` leaves 5,656,576 bytes. The guest
test stubs `busctl` to fail once and then succeed, and to fail on every
attempt; the latter must deny the pending card. Equal numeric session IDs
with different prefixes use a lexical tie-break, independent of list order.
Both kiosks have an independent root `ExecStopPost` restore helper outside
the listener and presenter's task-limited cgroups. The 180-second card kiosk
runtime limit stops a stranded kiosk after the maximum
120-second ticket lifetime. A worst-case `leave` can reach its kiosk stop at
about 120 + 45 seconds waiting for a lock + 15 seconds in logind + 3 seconds
waiting for the desktop to report active, roughly 183 seconds; the runtime
limit can then stop the kiosk first, which the stop hook makes harmless.
Runtime expiry can overlap `leave`: `switch.lock` serializes them, the stop hook
checks its invocation ID, and thaw and activation are idempotent.
The attention screen's return also waits up to three seconds for the returning
session to report active before it stops the SAK kiosk.
The SAK kiosk has a 60-second limit: its slow path can spend up to 15 seconds
on each logind activation, five seconds displaying the phrase, and time polling the
seat. The two lock files are root-owned 0600, and lock waits are bounded at 45
seconds. `TimeoutStopSec=70` gives the root hook time to wait for the switch
lock and retry logind activation. On a lock timeout it attempts to thaw the
desktop in its own return record, then exits with failure. Each stop hook
restores only state tagged with its kiosk invocation. The hook thaws the
nominated desktop and reactivates its checked seat session from root-owned state. The guest lowers
the listener's task limit after a freeze
and the presenter's limit while a card is active: it requires a denied card,
an unfrozen desktop and its original active session.
A stale card-session record is cleared and shown as a trusted error. The pending-card
path keeps the original prompt's nomination, 600 ms delay, verb noun and
explicit click rules. No requester-supplied session identifier or phrase is
accepted. On the image, the listener is a system service with only the fixed
root helper as its display action.
The guest checks that the prompt account cannot open either lock, an active
kiosk cannot be replaced by a second card start, and short runtime limits for
both kiosks restore the desktop. The expired card is denied without executing
the requested service restart.

## Reproduce

Run from the outer repository with `TMPDIR` under `local/tmp/way-sak`,
`XDG_RUNTIME_DIR` and `DBUS_SESSION_BUS_ADDRESS` set as in `RULES.md`:

```sh
sh tests/way-sak/run.sh   # builds the sak variant (way-sak.config, tests/way-sak/kernel.config) when absent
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
Same-width look-alike frames change the private phrase and one word of the
trusted error line. Both substitutions are visible to their matching judges
and must fail when checked against the genuine text.

The image build includes `kernel/configs/way-sak.config` and refuses a reused
kernel without built-in SAK or one with test-only uinput. It extracts the
embedded configuration from the **copied** `builder/kernel/bzImage` and
compares it with the staged `kernel/config`; `CONFIG_IKCONFIG=y` is required
so `tools/product-kernel.py --extract` can read that packed configuration. A missing
embedded configuration fails closed. `tests/way-sak/regressions.sh` runs
`image-guard.sh` using a valid image kernel, a real no-SAK bzImage and a real
uinput-enabled bzImage; set `WL_IMAGE_KERNEL_OUT`, `WL_NO_SAK_KERNEL_OUT` and
`WL_UINPUT_KERNEL_OUT` to their build directories when their defaults are not
present (builder-guest outputs: the boot check refuses any other). The guard
gives the bad kernels a misleading good `.config`, in a fixture of copies shaped
as a guest build's output (`tests/way-tools/standin-kernel.sh`), so the image
builder reaches its packed-kernel check, and requires that check to refuse each. The Secure Boot
kernel build includes the SAK fragment too. Both first-boot walks keep the two
original yes/no questions unchanged; a holder sets a phrase after login through
the trusted attention screen. The image provisions the listener and kiosk before
the first desktop login.

## First boot

Before setup completes there is no account and no session to return to. While the image's
first-boot setup screen runs (`way-firstboot-screen.service`, the same kiosk account and Cage
invocation, on VT 1), `session-control attention` activates that screen's session instead of
starting the attention kiosk; while setup is starting it does nothing. The setup screen never
shows or asks for a phrase. Once `/etc/way/setup` exists the gesture behaves as above. See
[way-image.md](way-image.md), "The setup screen".

## Two-user image binding

On the installed image, the trusted screen selects the active local account’s private phrase; the greeter discloses no account phrase. A pending card remains bound to its own nominated session when the attention key is pressed. See [way-seats.md](way-seats.md).
