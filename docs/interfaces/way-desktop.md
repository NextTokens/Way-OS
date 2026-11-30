# Way Desktop: the Ask Bar on GNOME 48 (and 50 on the earlier base)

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

`desktop/extension/` provides the Ask Bar. Consent is not part of the desktop: agent approvals
are answered only on the trusted card of [way-prompt.md](way-prompt.md), a separate session on its
own screen that names the kernel's requester ("Retired desktop approval dialog" below).
`tests/way-desktop/` drives the Debian desktop instance through QMP. No kernel or existing service source was changed.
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
sh tests/way-desktop/run.sh
sh tests/way-desktop/regressions.sh
```

`build.sh` stages private W1/Ask builds, their libraries, the extension and the test payload.
The payload contains both `run.sh` and `test.sh` and refuses to execute outside the instance.
It installs only into the throwaway guest. Its first login is terminated cleanly after the
extension is installed; a new guest login loads the extension. No host desktop bus is used.
The outer scripts use the host user scope only for the project's QEMU resource limits.

The runner boots `desktop.qcow2` through `tools/instance/run-instance.sh`, with 2 GiB RAM,
four CPUs, a 180-second outer deadline and private QMP/VNC sockets. No network is needed.
The controller finds its own instance by a random run marker on the serial console, sends
virtual keyboard/tablet events through QMP, and takes four screenshots. It never uses Shell
Eval, accessibility actions or a UI testing entry point in the extension. Pillow checks the
resulting pixels; the guest checks that no desktop approval program, socket or dialog code is
installed.
GNOME's default 1280x800 display, scale and fonts are the acceptance fixture.

The instance prints `run-instance: PASS`; the controller then requires
`outside pixel and outcome checks: PASS` and `desktop outside judge: PASS`. A controller
failure is a failed test even if the guest passed. Results and screenshots remain in the
instance run directory printed by the judge. The committed [evidence](../../tests/way-desktop/evidence/debian13/outside-judge.json)
records the passing pixel/outcome checks of a run on the *Debian* base.

`regressions.sh` runs the existing service and Ask suites in plain and sanitizer builds,
then the existing LSM normal, audit notpm and consent normal guest suites. Their test cases
are unchanged. The service suite's scratch override is used; a private copy of the Ask
driver substitutes only its root lookup and scratch path. The kernel drivers run in a
private copied fixture, as W1's regressions do. This keeps sockets, temporary credentials,
initramfs images and logs under this unit's scratch instead of overwriting other sessions.

## GNOME 48 (Debian base), and GNOME 50 on the earlier base

The desktop code runs on Debian 13's GNOME 48 and ran unchanged on the earlier base's GNOME 50.
The earlier base has left the tree (`docs/interfaces/way-instance.md`, "Bases"); what this
section says of GNOME 50 is the record of that base, kept for comparison. Each suite runs on the
Debian base's `desktop` and `way-prompt` disks (`tools/instance/payloads/desktop`,
`way-prompt-prepare`; both payloads carry a `bases` file, which names `debian`).

**The desktop layer.** One payload with one package list (`packages.debian`: `gnome-core
network-manager fonts-dejavu-core`, from Debian's `main` through the base's pinned snapshot
only), no recommended packages; the earlier base's list left the tree with it. The account is
the base's own: `account.sh` reads `.way-base` (`WL_INSTANCE_USER`) and refuses a disk without
that record or of another base; no payload or test of the desktop layer, the way-desktop and
way-prompt suites and the SAK walk names an account (other suites still do:
`tests/way-auditload`, `tests/way-phrase`, `tests/way-redteam5`; the earlier base's
`image/builder.sh`, which named one too, left the tree with that base). GDM's file is the one
Debian's GDM reads, `/etc/gdm3/daemon.conf` (the earlier base's read a patched
`/etc/gdm3/custom.conf`). It sets automatic login, `WaylandEnable=true` and `XorgEnable=false`.

**Wayland only, and it cannot be otherwise.** GNOME 48 still has an X11 session (Debian's
`gnome-session-xsession`, "GNOME on Xorg") and GDM 48 starts Xorg when an X server is
installed and Wayland fails or is not chosen; GNOME 50 has neither. `wayland-only.sh` runs at
the end of the layer's build and fails it (no disk is kept) when an X server package (Xorg's,
Xvfb, Xnest, Xephyr, a VNC X server, or a package providing `xserver`) or
`gnome-session-xsession` is installed, an X server program is on the system's paths, GDM would
find a session file where it looks for X sessions (`/usr/share/xsessions`,
`/usr/local/share/xsessions`, `/etc/X11/sessions`, `/usr/share/gdm/BuiltInSessions`), no
Wayland session exists, or GDM's file turns Wayland off or does not turn Xorg off. Every
reason is printed. `tests/way-desktop/layer-control.sh` is its negative control: the same
layer with `gnome-session-xsession` added must fail on the check. The way-desktop and
way-prompt payloads run the same check (without the GDM key, which older disks lack) on the
disk under test, and `payloads/desktop-check` refuses an X11 session or offered X session.
Xwayland is installed (as it was on the earlier base) and is not an X server of that kind: the compositor
starts it for X clients of the session it belongs to (below).

**What changed in the extension for 48.** Two things (the trusted screens' changes for the
older stack are in [way-prompt.md](way-prompt.md), "Processes and authority": the session
class, `desktop/prompt/kiosk-session`, the device-group check, and the face `card.js` and
`no-card.js` name):

| Change | Why |
|---|---|
| `metadata.json` declares `"shell-version": ["48", "50"]` | Shell 48 refuses an extension that does not name it (state OUT OF DATE). Never `disable-extension-version-validation`, which would admit any user extension of any version. |
| `toggle-ask` is bound in `Shell.ActionMode.NORMAL \| Shell.ActionMode.OVERVIEW` | Debian's Shell 48 starts the session in the Overview (upstream's default; Ubuntu's 50 does not), and the Shell filters a binding outside the current action mode before it fires: Super+/ went to the Overview's search. The Shell's own Overview bindings use the same pair on 48 and 50. Not a timer, not closing the Overview: the shortcut works in the state the session is in. |

The Ask Bar step runs in the state the session starts in. The prompt and attention walks
hide the Overview first through the Shell's own D-Bus property (`org.gnome.Shell`
`OverviewActive`) and wait until the Shell reports it hidden, so that an ordinary window shows as
one, not as an Overview preview. That is fixture state, not part of the security behaviour.
Nothing else changed in the extension: `St.BoxLayout`'s `vertical` is deprecated in 48 in favour
of `orientation` and still works on both.

**Interfaces the desktop code uses, and the versions they were seen working on** (earlier
base, retired: Ubuntu 26.04; Debian base: Debian 13, snapshot 20261118T000000Z):

| Interface | Used by | Earlier base | Debian base |
|---|---|---|---|
| GNOME Shell extension API: `Extension`, `getSettings`, `Main.wm.addKeybinding`/`removeKeybinding` (`Meta.KeyBindingFlags.IGNORE_AUTOREPEAT`, `Shell.ActionMode`), `Main.layoutManager.addChrome`/`removeChrome`/`primaryMonitor`, `global.stage` `captured-event`/`set_key_focus` | `desktop/extension` | gnome-shell 50.1-0ubuntu1.5 | gnome-shell 48.7-0+deb13u2 |
| Mutter/Clutter/St (via the Shell): `Clutter.EventType`, `KEY_*`, `EVENT_STOP`, `ActorAlign`, `St.BoxLayout`/`Label`/`Entry`/`ScrollView`/`Button` | `desktop/extension` | libmutter-18-0 50.1-0ubuntu2.5 | libmutter-16-0 48.7-0+deb13u1 |
| GIO: `SocketClient`, `UnixSocketAddress`, `DataInputStream`, `SubprocessLauncher` | extension | GLib 2.88.0 | GLib 2.84.4 |
| `org.gnome.Shell` `OverviewActive` (D-Bus property, read and set) | the payloads | 50.1 | 48.7 |
| `gnome-extensions info`, `gsettings`, `glib-compile-schemas`, `dconf update` | the payloads | as the Shell | as the Shell |
| GDM: automatic login, `WaylandEnable`, `XorgEnable` | desktop layer | gdm3 50.1 (`custom.conf`) | gdm3 48.0-2 (`daemon.conf`) |
| GTK 4 through `gjs -m`: `Application`, `ApplicationWindow`, `fullscreen`, `present`; for the kiosk card `CssProvider.load_from_string`, `StyleContext.add_provider_for_display`, `Window({decorated:false})`, `Overlay`, `Box`, `Entry`, `Button({focusable:false})`, `EventControllerKey` (capture phase), the frame clock's `after-paint`, `close-request` | `tests/way-desktop/cover.js`, `desktop/prompt/card.js`, `no-card.js` | GTK 4.22.4, libadwaita 1.9.1, gjs 1.88.0 | GTK 4.18.6, libadwaita 1.7.6, gjs 1.82.3 |
| Kiosk compositor: `cage --` with `WLR_BACKENDS=drm,libinput`, `WLR_RENDERER=pixman`, `LIBSEAT_BACKEND=logind`; `wlr_xwayland_create` interposed | `desktop/prompt/*.service` | cage 0.2.1-1, wlroots 0.19.2-1, libseat 0.9.2-2 | cage 0.2.0-2, wlroots 0.18.2-3, libseat 0.9.1-1 (cage logs "Cannot create XWayland server" under the interposer) |
| logind and the service manager: `PAMName`, `TTYPath=/dev/tty8`, `XDG_SESSION_CLASS=user-light`, `ActivateSession`, `systemctl freeze`/`thaw`, `FreezerState`, `RuntimeMaxSec`, `InvocationID` | `desktop/prompt/session-control`, `restore-session`, the kiosk units | systemd 259.5 | systemd 257.13. Its logind has no `user-light` class (added in 258); the kiosk sessions use the class `user` with the kiosk account's user manager masked, decided from the installed systemd and checked when provisioning and at every kiosk start (`desktop/prompt/kiosk-session`; [way-prompt.md](way-prompt.md), "Processes and authority"). The earlier base kept `user-light` |
| PAM: `pam_unix`, `pam_systemd`, `pam_permit`; `common-session` and `common-session-noninteractive` | `desktop/prompt/install-guest.sh`, `pam_way_rights.c` | as the base | as the base |
| Xwayland (not used by our code; present for the user's X clients) | | 24.1.10 | 24.1.6 |

**X clients in the user's session (Xwayland), 48 against 50.** Both Shells listen on `:0` and
start Xwayland for X clients of the session (on Debian's 48 it was already running for
`gsd-xsettings`). An X client of the desktop user, unconfined, can connect with the session's
cookie (`XAUTHORITY` in the user's manager environment) and use XTEST to fake input to other X
clients. The Ask Bar is a Shell actor drawn by the compositor, not an X window. While the retired
desktop dialog existed, the desktop suite's X probe showed on Shell 48 that XTEST input of such a
client left that dialog untouched (on the earlier base's Shell 50 its positive control did not
hold, so it showed nothing there); the probe left the tree with the dialog. What differs on 48 is
not Xwayland but the X11 session: under "GNOME on Xorg" the Shell itself is an X client and any X
client of the user could watch and inject into it. That session is what the layer refuses. The
kiosk card and attention screen run on VT 8 in their own compositor, without any X listener (the
interposer); `tests/way-redteam5/run.sh desktop` checks both X access steps.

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

## Retired desktop approval dialog

The first consent path was a GNOME Shell dialog ("Allow this agent action?") drawn inside the
person's desktop by this extension, fed by a nominated Rust helper, `way-desktop-presenter`,
over `/run/way-desktop/presenter.sock`. It trusted the user's Shell, every extension loaded into
it and the desktop compositor for presentation and input, and it could not show the private
phrase. It has left the tree: the helper and its recipe (`desktop/build.sh`), its program row in
`image/programs.policy`, its build in the image's builder guest, the extension's socket client,
dialog and styles, the image session's `way-desktop` runtime folder and the desktop suite's dialog
walk. The prompt's C seam that both presenters shared, `desktop/helper/adapter.c`, stays: the
trusted card's presenter includes it (`desktop/prompt/adapter.c`).

Approval now has one path, the trusted card session of [way-prompt.md](way-prompt.md). Its card
names the requesting agent by the kernel ticket's principal and the user it acts for, and shows
the card's state and deadline. A built image is refused when it carries the old dialog
(`image/packages/shipguard.py`, run by `image/packages/check.py`; the scope of this check, an
accidental shipment and not a hostile builder, is the lead's decision in
[way-image.md](way-image.md)):

- any entry named `way-desktop-presenter` or `way-desktop-session.service` (a link, folder or
  drop-in too), or the path `way-desktop/presenter.sock`;
- in any file, a package's or not, those names (in a program: "interface in a program") or the
  socket path, and a package's file list naming them. A package's ownership exempts a file from
  the mock and credential checks only, never from this one;
- any unit named `way-desktop*` (its file, a link to it, or its drop-in folder), and in a unit or
  drop-in a `RuntimeDirectory=`, `StateDirectory=`, `CacheDirectory=`, `LogsDirectory=` or
  `ConfigurationDirectory=` entry whose path, before or after its `:`, is or lies below
  `way-desktop`; in a temporary-files file a line whose path is or lies below `/run/way-desktop`
  or `/var/run/way-desktop`;
- a generator (system, user and environment generators, in every folder systemd reads them from)
  that is not a package's file with the MD5 dpkg recorded for it;
- any GNOME Shell extension, in any folder, but ours; ours with a file it does not track, without
  one it does, or with bytes that differ from the tracked ones; and any extension file that uses
  `ModalDialog`, the Shell's modal dialog. Only `schemas/gschemas.compiled`, which the image's
  build compiles from the tracked schema, is not compared: a change there can change the
  extension's settings only, never its code.

Settings files are read as systemd reads them: whole logical lines, a comment line skipped even
inside a continuation (systemd.syntax(7)), quotes removed, C escapes (`\x2d`, octal, `\u`)
decoded, and the specifiers systemd expands there (`%n`, `%N`, `%p`, `%P`, `%i`, `%I`, `%j`,
`%J`, `%t`, `%S`, `%C`, `%L`, `%E` and others) expanded for the unit's own name, a link's name for
a linked unit; the temporary-files path field the same way. Each folder systemd and the Shell read
(the system and user unit folders, the tmpfiles folders, the generator folders, the extension
folders, and those of `root`, `etc/skel` and each `home` account) is resolved inside the image root
before it is inventoried, so a link put in place of a folder is judged at its target, and a link
that leaves the root is refused. A settings file above 4 MiB is refused, never skipped.

Names are matched as whole words, so the Ask Bar's own names (`way-desktop@waylinux`,
`/usr/lib/way-desktop/ask`, `way-desktop-ask`) pass. Other files are read whole, in 1 MiB windows
with an overlap, and a match at a window's edge is judged in the window that also holds its
neighbours. `tests/way-image/shipguard_test.py` holds a refused case for each of these forms (among
them each review's: a padded setting line, a package-owned client, an extension using
`ModalDialog`, a continuation across a comment, an escaped or specifier-built name, the `:` form,
a unit named `way-desktop`, a folder replaced by a link, an unrecorded generator), the window edge
cases and the Ask Bar's acceptance. Run on the last built preview (2026-11-21, made before the
dialog left) with `WL_SHIPGUARD_PREVIEW` and `WL_SHIPGUARD_PREVIEW_BEFORE_REMOVAL=1`, it requires
exactly that preview's eleven findings, by path and rule (its presenter, session unit, extension
and manifest), and nothing else, so nothing in Debian's own files is refused; the next built
preview must pass with no finding.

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

### Agents and the desktop session

An agent launched by the existing `way-agent-run` / `way-launch agent` loses inherited
file descriptors, supplementary groups and all rights except ISSUE. Its Landlock ABI 10
rules admit pathname UNIX resolution only for the exact gate socket. It cannot connect to the
desktop session bus (hence Mutter's remote-desktop D-Bus input API), the actual AT-SPI
accessibility bus, the Wayland display socket, the prompt's socket or the private plane, or open
`/dev/uinput`, other input devices or unrelated device interfaces. Abstract UNIX sockets are
scoped to the Landlock domain; switching from pathname to an abstract bus address cannot escape
it. The existing transient unit additionally sets NoNewPrivileges, AF_UNIX-only addressing,
namespace/control-group/kernel protections, MemoryMax 48 MiB, TasksMax 12, CPUQuota 20% and a
30-second lifetime.

Where that is shown: the prompt suite (`tools/instance/payloads/way-prompt/test.sh`) opens the
user's AT-SPI bus and a harmless character-device fixture at the `/dev/uinput` path to the agent's
uid, has an unconfined process of that uid reach both, and requires the same calls through
`way-agent-run` to fail with a Landlock refusal; so the denial is not merely a different uid.
This kernel has no uinput driver, so it proves the pathname refusal, not driver behaviour.
`tests/way-redteam5/run.sh desktop` checks the session bus and Wayland refusals for the same uid.

An **unconfined process of the desktop user remains outside the agent threat model**. It can
reach the session and accessibility buses and the compositor's input interfaces subject to their
own policy, change user desktop settings and install user extensions. It cannot answer a card:
the card runs on VT 8 in its own compositor, the desktop's slice is frozen while it is up, and
its socket admits only the dedicated kiosk account with zero Way rights
([way-prompt.md](way-prompt.md)). Agents must always enter through the confined launcher;
launching an agent as an ordinary desktop process loses this guarantee.

## Acceptance evidence (historical)

The committed screenshots are from the desktop suite's passing run of 2026-11-29 on the *Debian*
base (main `f53f527d`; [README](../../tests/way-desktop/evidence/README.md)), not mock-ups. That
run also walked the retired desktop dialog; its pictures left the tree with the dialog, and its
[verdict](../../tests/way-desktop/evidence/debian13/outside-judge.json) still counts them. An
earlier run on the earlier base (2026-11-14) passed too; its screenshots left the tree by
decision 14 ([DECISIONS.md](../DECISIONS.md)).

| Step | Screenshot and observation |
|---|---|
| Desktop | [01 — the session in the Overview, where Shell 48 starts it](../../tests/way-desktop/evidence/debian13/01-desktop.png) |
| Shortcut | [02 — bottom bar open](../../tests/way-desktop/evidence/debian13/02-ask-open.png) |
| Answer | [03 — mock provenance on every row](../../tests/way-desktop/evidence/debian13/03-labelled-answer.png); 11 visible labelled rows checked |
| Escape | [04 — bar closed](../../tests/way-desktop/evidence/debian13/04-ask-closed.png); restored background pixels (the same picture as 01) |

| Command/check | Result |
|---|---|
| `sh tests/way-desktop/run.sh` | PASS on that run, which still walked the dialog (ten screenshots); the suite now takes four |
| Existing `tests/way-services/run.sh`, private scratch | PASS; all units and 13 scenarios in both plain and ASan/UBSan builds |
| Existing `tests/way-ask/run.sh`, private scratch driver | PASS; 53 checks in each of plain and ASan/UBSan builds |
| Existing `tests/way-lsm/run.sh normal`, private fixture | PASS; 19 tests |
| Existing `tests/way-audit/run.sh notpm`, private fixture | PASS; 16 tests, intentionally UNANCHORED |
| Existing `tests/way-consent/run.sh normal`, private fixture | PASS; 8 tests |

The desktop run does not start a software TPM; it does not repeat
W1's separately verified TPM-anchored audit gate. Real model providers, production session
provisioning and alternate screen/font configurations are not tested here. Existing shared files were left unchanged; all additions are in this unit's
owned desktop, test, payload and interface paths.

## Two-user image binding

The installed Ask Bar runs in each logged-in GNOME session. Its CLI and broker use the caller's authenticated uid, while the installed isolated presenter follows the active seat session as specified in [way-seats.md](way-seats.md). The GNOME Shell presenter of the first consent path has left the tree (above).
