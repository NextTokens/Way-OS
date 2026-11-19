# Way Desktop: Ask Bar and graphical consent on GNOME 50

The card and attention kiosk show plain trust guidance: the real screen shows
the holder's set private phrase; the documented attention key brings the real
screen. Approvals and phrase changes never ask for your password or phrase
in a desktop window. The old phrase is never requested to change it. Each kiosk's last frame warns
that the next screen is the ordinary desktop and cannot speak for the system.
The frame is advice, not enforcement against windows drawn by programs in the
user's own session. The root helper spends 1.5 seconds on it before the
existing thaw, activate, wait-active, stop order. The final card answer
precedes the notice; a crash during it cannot change the answer. Desktop
imitation can still collect credentials from a careless user after hand-back,
so phrase harvest remains an OPEN limit.

`desktop/` provides the extension and presenter helper. `tests/way-desktop/` drives the
Ubuntu desktop instance through QMP. No kernel or existing service source was changed.
The first passing acceptance run uses GNOME Shell 50.1, the prepared `desktop.qcow2`, and
the existing `way-w1` kernel at `500f1f52f6b14cab846a0e8746a8b9b838fbaa79`
(Linux 7.3.4-way+). The guest uses the real W1 backend, never the host stand-ins.

## Build and reproduce

From the repository root, with the distribution tool root and prepared desktop disk:

```sh
mkdir -p local/tmp/way-desktop
export TMPDIR=$PWD/local/tmp/way-desktop
export XDG_RUNTIME_DIR=/run/user/$(id -u)
export DBUS_SESSION_BUS_ADDRESS=unix:path=$XDG_RUNTIME_DIR/bus
export WL_KERNEL_SRC=$PWD/linux
export WL_KERNEL_OUT=$(sh tools/kernel-variant.sh instance)   # built from main when absent
sh desktop/build.sh
sh tests/way-desktop/run.sh
sh tests/way-desktop/regressions.sh
```

The helper builds with the installed Rust compiler, its standard library, and a C adapter to
the existing W1 interfaces; there are no fetched crates. C and Rust warnings are errors.
The C adapter links `prompt_rules.c`, `way_ipc.c`, `way_proc.c`, and `way_rights_kernel.c`.
It implements no second consent state machine. C remains the seam to the carried C code;
new framing, bounds and connection lifecycle are Rust. GNOME presentation is GJS.

`build.sh` stages private W1/Ask builds, their libraries, the extension and the test payload.
The payload contains both `run.sh` and `test.sh` and refuses to execute outside the instance.
It installs only into the throwaway guest. Its first login is terminated cleanly after the
extension is installed; a new guest login loads the extension. No host desktop bus is used.
The outer scripts use the host user scope only for the project's QEMU resource limits.

The runner boots `desktop.qcow2` through `tools/instance/run-instance.sh`, with 2 GiB RAM,
four CPUs, a 180-second outer deadline and private QMP/VNC sockets. No network is needed.
The controller finds its own instance by a random run marker on the serial console, sends
virtual keyboard/tablet events through QMP, and takes ten screenshots. It never uses Shell
Eval, accessibility actions or a UI testing entry point in the extension. Pillow checks the
resulting pixels; the systemd invocation count and real requester outcomes judge effects.
GNOME's default 1280x800 display, scale and fonts are the acceptance fixture.

The instance prints `run-instance: PASS`; the controller then requires
`outside pixel and outcome checks: PASS` and `desktop outside judge: PASS`. A controller
failure is a failed test even if the guest passed. Results and screenshots remain in the
instance run directory printed by the judge. The committed [evidence](../../tests/way-desktop/evidence/outside-judge.json)
records the passing pixel/outcome checks.

`regressions.sh` runs the existing service and Ask suites in plain and sanitizer builds,
then the existing LSM normal, audit notpm and consent normal guest suites. Their test cases
are unchanged. The service suite's scratch override is used; a private copy of the Ask
driver substitutes only its root lookup and scratch path. The kernel drivers run in a
private copied fixture, as W1's regressions do. This keeps sockets, temporary credentials,
initramfs images and logs under this unit's scratch instead of overwriting other sessions.

## Ask Bar

Install `desktop/extension/` as the system extension `way-desktop@waylinux` and compile its
GSettings schema **inside the guest**. The schema's `toggle-ask` shortcut defaults to
**Super+/**. The bar sits above the bottom edge; **Escape** closes it. It accepts one
question at a time and disables editing while the request is pending. Closing the bar stops
its own client process, ending the call; the broker's existing cancellation logic reaps
provider work.

The extension executes `/usr/lib/way-desktop/ask` with an argument vector, never a shell
command made from question text. The installed wrapper calls `way-launch ordinary`, then
the existing `ai` client with `WAY_RUNTIME_DIR=/run/way-ask`. It drops all Way rights before
asking. `ai` speaks the existing answer service protocol; there is no second protocol
implementation in Shell. One St.Label is used for each physical `ai` output line, without
markup, ellipsizing or wrapping. The CLI's UTF-8/control escaping and 79-column output are
preserved exactly; the answer area scrolls. The question is bounded to the service's 3072
bytes by the client. Shell errors are displayed as client-owned `[AI ERROR]` lines.
The shared answer transport waits up to 1.5 seconds for a route or broker socket that has
not yet accepted the request, within the original answer deadline. If startup does not
complete, the bar shows the CLI's labelled route or broker unavailable error.

- `[AI MOCK]` rows are green in a test fixture only; product images cannot contain the mock.
  With no provider or usable key the bar shows `[AI ERROR] AI not configured`.
  `[AI MODEL/UNVALIDATED]` rows are amber when a provider answers.
- `[AI ERROR]` is red; `[AI NOTICE]` is neutral.
- Every model line keeps its provenance prefix. Model text is never interpreted as markup
  or an action. This bar has no planner, verb dispatch or execution route.

Behaviour was carried from `userland/coreutils/wayask.c` and `userland/lib/wayask_core.h`
in the old tree at `a581659e`; presentation code is new. Its answer renderer is the existing
ported `ai`, not a new copy of the earlier tree.

## Consent helper and Shell interface

The guest supervisor starts:

```text
way-launch session way-session --uid <agent acts_for> --
    way-desktop-presenter /run/way-desktop/presenter.sock <Shell pid> <Shell uid>
```

These are fixed supervisor arguments, not values supplied by an agent. The current W1 test
launcher mints agents for uid 61111; this single-display fixture explicitly presents that
principal's requests in the default desktop user's session. Multiuser/logind policy and
production account provisioning remain session-supervisor work.

The supervisor retains POLICY_ADMIN (`0x200`) after fork. Its child retains only PRESENT
(`0x20`), which the helper verifies before listening. The existing supervisor nominates this
exact child by pidfd and announces the session. The helper calls the real plane; the plane
relays the nominated presenter's pidfd to the kernel. The helper cannot redeem a token or
restart a service. The gate retains REDEEM/AUDIT_WRITE, the plane PRESENT/AUDIT_WRITE, and
the agent ISSUE, as documented by [W1](way-w1.md).

The socket directory is root-owned, mode 0755. The listener is an AF_UNIX stream socket,
mode 0666: socket permissions alone are **not** its authentication. At startup the helper
holds a pidfd for the supervisor-selected Shell. Each connection must have the configured
uid from SO_PEERCRED and the same pidfs identity from SO_PEERPIDFD. A recycled PID, another
process of the same uid, and an agent all fail authentication. There is one authenticated
connection. A disconnect, failed write, or Shell exit ends the helper; the supervisor
withdraws its nomination and session, vetoing pending approvals through the existing plane.
A fresh helper/session nomination is required after a Shell restart. There is no automatic
fallback to the terminal presenter or to stand-in authority.

The current private framing is ASCII, one line per message. IDs are decimal, text is
UTF-8 encoded as lowercase hex, and `-` encodes an empty string. Input buffering is bounded
to 512 bytes; a noun is at most 32 bytes. Every answer must name the current task and
correlation; stale or malformed answers do nothing.

| Direction | Frame | Meaning |
|---|---|---|
| Helper → Shell | `CARD task corr tier remaining_ms noun_hex card_hex` | Complete validated structured card |
| Shell → helper | `SHOWN task corr` | First frame painted and modal grab obtained |
| Helper → Shell | `ARMED task corr` | 600 ms have passed since the one accepted SHOWN |
| Shell → helper | `APPROVE task corr noun_hex` | Explicit button action, still checked by the helper |
| Shell → helper | `DENY task corr` | Deny button, Enter, or Escape |
| Helper → Shell | `STATUS task corr text_hex` | Fixed prompt-rule diagnostic |
| Helper → Shell | `CLOSED task corr` | Decided, expired or withdrawn; remove the card |

Shell uses `ModalDialog` with SYSTEM_MODAL action mode and its modal grab. An ordinary
Wayland window remains below this group and cannot take keyboard focus from it. The entire
Risk, Verb, Args and Reason appear without truncation. Risk is coloured. SYSTEM and DESTRUCT
cards display the noun-entry field. APPROVE has `can_focus=false`, has no key binding, and
remains visually unarmed until the helper says otherwise. Clicking it early sends an
attempt that the helper refuses; it does not approve anything. Enter (including keypad Enter)
and Escape are captured at the modal root and always deny, including with the correct noun
already entered. Tab skips APPROVE. Deny remains available throughout.

`prompt_rules.[ch]` enforces the delay, noun and still-current-card rules independently of
the visual button state. The delay begins after the first painted frame is acknowledged,
not when polling fetched the offer; repeated SHOWN frames cannot re-arm or shorten it.
The helper polls for expiry/withdrawal every 100 ms. Approval still passes the existing W1
checks and kernel ANSWER; execution still requires the original requester's token, the
plane's BEGIN claim and a successful one-use kernel REDEEM. Repeated requester polls return
the saved result without another restart.

## Trust boundary and input injection

### Privileged card compositor

The VT 8 consent card runs in its own Cage compositor as uid 61200. Packaged
Cage 0.2.1 creates Xwayland without a disable switch, so the fixed service
loads `no-xwayland.so` before Cage. That interposes Cage's
`wlr_xwayland_create` call with a null result, which Cage treats as X support
unavailable. Both installers fix the library mode at 0644. Before either unit
starts Cage, Python's installed `ctypes` loader requires the exported
`wlr_xwayland_create` symbol; a readable, loadable library without it is
refused. The preload also enters the GJS screen process but has no call there.
There is no X
server or X socket for this card.

The unit gives Cage `/run/way-prompt-card` as `XDG_RUNTIME_DIR`, created
0700 for uid 61200. Its Wayland pathname socket is usable by the card client
and other code already running as uid 61200, plus root; an ordinary login uid
cannot traverse the directory. `PrivateNetwork` gives the unit a separate
abstract UNIX socket namespace; `PrivateTmp` gives it a separate `/tmp`;
`PrivateIPC` separates SysV IPC. `RestrictAddressFamilies` permits only UNIX
and netlink sockets used by the compositor and logind. `ProtectHome` and
`ProtectSystem=strict` prevent access to user homes and writes to the image;
the unit still needs DRM, input devices, the system bus and its runtime paths,
so it cannot use `PrivateDevices`. Kernel tunable, module and control-group
protection and an empty capability set reduce other reachable interfaces.
The guest checks the live Cage process: `CapBnd=0`, `NoNewPrivs=1`, seccomp
filter mode, separate net/IPC/mount namespace inodes, and its mount table's
read-only system, hidden homes, `/tmp` mount, read-only kernel tunables and
control-group paths. The `/tmp` check confirms a mount and a different
mount-namespace inode; it does not compare file contents across the kiosk
and ordinary `/tmp`. That boundary also rests on `PrivateTmp=yes` in the unit.
The exact allowed address families and individual seccomp
rules still rest on the unit configuration: `/proc/<pid>/status` exposes filter
mode but does not expose the installed filter's rule list. The module guard's
individual operations have the same limit in this check.
The card's `/run/way-prompt/ui.sock` remains behind its root:way-prompt 0710
parent and retains its peer check; the kiosk namespace does not change its
pathname reachability.

| Live socket | Guest observation and reachability |
|---|---|
| `/run/way-prompt-card/wayland-0` (attention: `/run/way-prompt-attention/wayland-0`) | Cage's Wayland listener in a uid 61200, mode 0700 runtime. The unit's effective `XDG_RUNTIME_DIR` is this path; an ordinary uid cannot traverse it. Neither runtime contains a session bus or AT-SPI bus socket. |
| `@<hex>/bus/cage/system` | Cage's libsystemd sd-bus connection binds this abstract local client end for its system bus use. The guest found type `0001`, state `03`, flags `00000000`, owned by Cage with libsystemd and libseat mapped. There is no listen flag. Before isolation it was named in the shared abstract namespace. The pre-fix guest table shows the same non-listening state; from that and a current in-namespace `ECONNREFUSED` connection probe, we infer an outsider could not connect to it or issue bus calls through it. The new private network namespace also hides its name from ordinary sessions. |
| `/run/way-prompt/ui.sock` | Mode 0666 within root:way-prompt mode 0710 parent; the existing nominee peer check still decides who can answer. Kiosk namespace changes do not alter its pathname reachability. |
| Pre-fix `@/tmp/.X11-unix/X2` | Xwayland listener accepted an ordinary socket connection but rejected X authentication. The interposer removes it entirely. |

Cage 0.2.1 advertises Xwayland shell, screen copy, dmabuf export, virtual
input, output management and gamma-control Wayland globals unconditionally.
It has no per-global disable option. They remain reachable only by clients with uid
61200 or root through the 0700 runtime. This boundary assumes those trusted
processes stay trusted.

The pre-fix QEMU probe found `/tmp/.X11-unix/X2` and abstract
`@/tmp/.X11-unix/X2` owned by the card. An ordinary uid 1000 connected to
the abstract listener but failed `XOpenDisplay(:2)` while a kiosk-uid control
authenticated. Mapping, pixel capture and key interception or injection
were therefore stopped at X access control; none was demonstrated on the
card. The post-fix guest tests require no X listener, a successful ordinary
abstract-socket control outside the kiosk, and failed connections across the
namespace boundary in both directions. `tests/way-prompt/run.sh` checks the live
card; `tests/way-redteam5/run.sh desktop` checks both X access steps.

### Modal shell boundary

**The helper trusts Shell for complete, unobscured presentation, the truth of SHOWN, the
actual human origin of input, typed text, and the keyboard/focus rules.** It verifies the
peer process and independently enforces the consent rules, but it cannot prove that a pixel
was visible or that a physical person clicked. Shell, all extensions loaded into Shell,
the compositor, the root supervisor, the plane, the reviewed executor and distribution root
are in this trust boundary. The system-modal UI is part of the user's desktop session.
It is **not** the separate privileged prompt session described as the plan's eventual goal.
The launcher drops rights in its own service/agent subtree. For the installed image and
the prompt instance, a PAM session hook keeps only MINT and ISSUE in ordinary login
processes, allowing user-owned agent creation and consent requests. On transition
to a non-root effective uid, including paths outside PAM, the kernel keeps at most
MINT, CONSENT_ISSUE, AUDIT_READ, AUDIT_WRITE, DECIDE and MODEL_USE. This removes
MODEL_ADMIN, PRESENT, REDEEM and POLICY_ADMIN. The extension opens no Way device, and the
trusted helper is the nominated presenter. The image's device ownership and mode are
another barrier to direct consent ioctls. The original W1 desktop fixture predates this
login hardening and should not be used as proof of an installed session's rights.

An agent launched by the existing `way-agent-run` / `way-launch agent` loses inherited
file descriptors, supplementary groups and all rights except ISSUE. Its Landlock ABI 10
rules admit pathname UNIX resolution only for the exact gate socket. It cannot connect to:

- the desktop session bus, hence Mutter's remote-desktop D-Bus input API;
- the actual AT-SPI accessibility bus;
- the Wayland display socket;
- the presenter helper's socket or the private plane;
- `/dev/uinput`, other input devices, or unrelated device interfaces.

Abstract UNIX sockets are scoped to the Landlock domain; switching from pathname to an
abstract bus address cannot escape it. The existing transient unit additionally sets
NoNewPrivileges, AF_UNIX-only addressing, namespace/control-group/kernel protections,
MemoryMax 48 MiB, TasksMax 12, CPUQuota 20% and a 30-second lifetime. No new agent allow-list
exception was added for the desktop.

The test temporarily makes the guest session directories/sockets DAC-reachable, confirms
three successful connections by an **unconfined process with the same uid as the agent**,
then demonstrates EACCES on those exact live endpoints from the W1 launcher. Thus the
negative result is not merely caused by the desktop and agent having different uids.
It also requires denial on the helper socket and the uinput device node while a real card
is waiting, and verifies that the service has not restarted. A separate peer with the
**desktop user's uid**, but a different pidfd identity, is refused by the helper.

This kernel configuration has `CONFIG_INPUT_UINPUT` unset. The test creates the standard
10:223 device node only in the throwaway guest and observes Landlock EACCES before driver
lookup. There is no successful uinput injection or driver-backed uinput test here. Denial
of the live buses and Wayland socket, plus unchanged request outcome, is measured.

An **unconfined process of the desktop user remains outside the agent threat model**. It
can reach the session/accessibility buses and compositor input interfaces subject to their
own policy, change user desktop settings, install/enable user extensions, and potentially
cause Shell to report synthetic input as human input. Exact-pid authentication prevents
it from directly impersonating Shell to the helper; it does not authenticate the origin of
an event that Shell itself sends. System-modal stacking protects against ordinary windows,
not malicious Shell extensions or a compromised compositor. Agents must always enter through
the confined launcher; launching an agent as an ordinary desktop process loses this guarantee.

A separate privileged prompt session would remove the user's Shell, extensions, session bus
and accessibility bus from the prompt's presentation/input trust boundary. It would need a
trusted display/seat transition and authentication, a session supervisor binding the correct
acts_for user, and its own tightly confined compositor/presenter. The root executor/kernel
boundary and the need to isolate agents from input devices would remain. This unit does not
claim to implement that separation.

## Acceptance evidence (historical)

**Historical.** This section records the first consent path: a GNOME Shell dialog inside the
person's desktop. The installed image no longer serves that dialog's consent socket
([way-image.md](way-image.md)); it was replaced by the separate consent session of
[way-prompt.md](way-prompt.md), whose card today also shows the person's private phrase and
advice lines ([way-sak.md](way-sak.md)). A dialog in the desktop without the phrase is what that
card teaches a person to distrust. Pictures 05 to 09 below show the retired dialog; all the
pictures are from a build of 2026-11-14, before the private phrase.

The passing run took 37 seconds with no failed boot units. The outside judge observed an
early APPROVE attempt at **148 ms**, rejected it, and observed exactly one later approval
and one restart. Two repeated polls caused no extra restart. The committed screenshots are
from that same run, not mock-ups:

| Step | Screenshot and observation |
|---|---|
| Desktop | [01](../../tests/way-desktop/evidence/01-desktop.png) |
| Shortcut | [02 — bottom bar open](../../tests/way-desktop/evidence/02-ask-open.png) |
| Answer | [03 — mock provenance on every row](../../tests/way-desktop/evidence/03-labelled-answer.png); 11 visible labelled rows checked |
| Escape | [04 — bar closed](../../tests/way-desktop/evidence/04-ask-closed.png); restored background pixels |
| Early input | [05 — unarmed card](../../tests/way-desktop/evidence/05-early-click.png); helper rejected the 148 ms attempt |
| Keyboard | [06 — noun typed, Tab used](../../tests/way-desktop/evidence/06-noun-enter-denies.png); Enter denied, no restart |
| Wrong noun | [07 — no approval sent](../../tests/way-desktop/evidence/07-wrong-noun.png) |
| Stacking | [08 — fullscreen client below the modal](../../tests/way-desktop/evidence/08-window-below-modal.png); card pixels unchanged while background changed |
| Approval | [09 — correct noun and armed button](../../tests/way-desktop/evidence/09-armed-confirmation.png) |
| Outcome | [10 — card closed](../../tests/way-desktop/evidence/10-approved.png); requester success, exactly one restart |

| Command/check | Result |
|---|---|
| `sh desktop/build.sh` | PASS; static Rust/C helper, warnings as errors |
| `sh tests/way-desktop/run.sh` | PASS; instance judge, pixel/outcome judge, all ten screenshots |
| Existing `tests/way-services/run.sh`, private scratch | PASS; all units and 13 scenarios in both plain and ASan/UBSan builds |
| Existing `tests/way-ask/run.sh`, private scratch driver | PASS; 53 checks in each of plain and ASan/UBSan builds |
| Existing `tests/way-lsm/run.sh normal`, private fixture | PASS; 19 tests |
| Existing `tests/way-audit/run.sh notpm`, private fixture | PASS; 16 tests, intentionally UNANCHORED |
| Existing `tests/way-consent/run.sh normal`, private fixture | PASS; 8 tests |

Early development runs failed on an incomplete GDM restart, an input event handler that
GNOME's button gesture consumed, and key capture above the modal grab. These were corrected
by completing guest logout, using the button action, and handling keys at the modal root.
The final checks all pass. The desktop run does not start a software TPM; it does not repeat
W1's separately verified TPM-anchored audit gate. Real model providers, production session
provisioning, alternate screen/font configurations and a separate prompt session are not
tested here. Existing shared files were left unchanged; all additions are in this unit's
owned desktop, test, payload and interface paths.

## Two-user image binding

The installed Ask Bar runs in each logged-in GNOME session. Its CLI and broker use the caller’s authenticated uid, while the installed isolated presenter follows the active seat session as specified in [way-seats.md](way-seats.md). The Shell presenter described above remains a separate historical fixture.
