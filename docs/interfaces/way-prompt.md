# Way prompt: consent on a separate session and terminal

The consent card and attention screen tell the holder that a set private
phrase marks the real screen, Ctrl+Alt+F10 on a supported keyboard brings it
from anywhere. Agent approvals and phrase changes never ask for your password
or phrase in a desktop window. They direct phrase changes to the trusted attention screen
after that key and say the old phrase is never requested. When unset, the
attention screen explains that the phrase will appear after it is set.

After a card answer is final, or when the attention screen is closing, the
last kiosk frame says, “Trusted screen closing. Next is your ordinary desktop;
it cannot speak for the system.” The root helper shows it for 1.5 seconds,
then preserves the established thaw, activate, wait-active, stop order.
The notice is advice while the trusted kiosk owns the display; it cannot
prevent a desktop imitation or a person entering a password and new phrase
there. That phrase-harvest limit remains OPEN.

In the standalone fixture, `way-prompt.service` gives its `ExecStopPost`
`session-control leave` hook a 10-second `TimeoutStopSec` budget. This is
the service's outer bound on the 1.5-second notice, switch-lock wait,
logind activation retries and active-seat polling.

Both fixed kiosk units use the installed Python `ctypes` loader as a start
gate for `no-xwayland.so`: the library must load and export
`wlr_xwayland_create` before Cage can start. Both installers set mode 0644.
The effective runtime directories are `/run/way-prompt-card` and
`/run/way-prompt-attention`, each mode 0700. Neither contains a kiosk session
bus or accessibility bus socket. The installed-image walk installs a
test-only isolation probe into its private disk copy, then reads its
results from `/run` over the serial guest channel for both live kiosks;
no probe is shipped in the product image.

The secure-attention gesture and private phrase added after this original
acceptance run are specified in [way-sak.md](way-sak.md). The historical
limitations and measurements below describe the earlier prompt build.

On the installed image, the attention kiosk also holds the only phrase editor.
Its short-lived `/run/way-prompt/phrase.sock` accepts only the dedicated prompt
uid while the physical attention screen is active; the user's session and
agents cannot traverse the directory. A separate root `way-phrase.service`
checks the account password through PAM and atomically replaces that uid's
root:`way-prompt` 0640 phrase file. It rejects an all-spaces phrase while
allowing internal spaces. It removes the old runtime copy. No phrase
backup is created. An unset phrase prevents a consent card from starting and
is announced plainly on the attention screen: without a holder-chosen phrase,
the card has no private indicator for the holder to compare against a look-alike.
An unreadable phrase is reported as unavailable. If the password verifier is
late or fails, the trusted attention screen still opens, but its editor is
unavailable for that gesture. The verifier has a five-attempt PAM lockout for
ten minutes, including across restarts of its short-lived service. The original fixture's static
phrase behavior below remains a separate test setup.

`desktop/prompt/` moves the consent card off the user's GNOME Shell. The privileged
nominee still uses the existing W1 plane, kernel tickets and `prompt_rules.[ch]`.
A dedicated account runs distribution Cage and one GTK/GJS client on VT 8. No kernel
change is needed. The tested kernel tip is
`500f1f52f6b14cab846a0e8746a8b9b838fbaa79`, Linux 7.3.4-way+.

## Reproduce

Run from the repository root, with the existing toolchain, W1 kernel and desktop disk:

```sh
mkdir -p local/tmp/way-prompt
export TMPDIR=$PWD/local/tmp/way-prompt
export XDG_RUNTIME_DIR=/run/user/$(id -u)
export DBUS_SESSION_BUS_ADDRESS=unix:path=$XDG_RUNTIME_DIR/bus
export WL_KERNEL_SRC=$PWD/linux
export WL_KERNEL_OUT=$(sh tools/kernel-variant.sh instance)   # built from main when absent

# Once: the kiosk layer, in two steps. The preparation installs the packages (only in the
# guest) into way-prompt-cage; provision-layer.sh provisions the kiosk and lays down the mask
# in a boot of its own and keeps that disk as way-prompt after a judged normal shutdown.
WL_INSTANCE_BASE=desktop WL_INSTANCE_COMMIT=way-prompt-cage WL_INSTANCE_NET=1 \
    sh tools/instance/run-instance.sh tools/instance/payloads/way-prompt-prepare
sh tests/way-prompt/provision-layer.sh
sh tests/way-prompt/provision-layer.sh control   # must fail on the check; keeps nothing

sh desktop/prompt/build.sh
sh tests/way-prompt/run.sh
sh tests/way-prompt/desktop-regression.sh
sh tests/way-prompt/regressions.sh
```

The preparation installs Debian's `cage`, `wayland-utils` and `fonts-dejavu-core`, with no
recommended packages: Cage 0.2.0-2, wlroots 0.18.2-3, libseat 0.9.1-1 and wayland-utils 1.2.0-2 (on the earlier base
the same payload installed Cage 0.2.1-1, wlroots 0.19.2-1, libseat 0.9.2-2 and wayland-utils
1.3.0-1). Debian 13's logind has no `user-light` session class: the kiosk sessions use the class `user` with the
kiosk account's user manager masked ("Processes and authority", below; the layer is made
with `tests/way-prompt/provision-layer.sh`). Cage was chosen because it runs one kiosk client, uses logind
through libseat, and needs no desktop shell or extensions. Its default disables VT
shortcuts; the service deliberately omits `-s`. See [Cage's distribution manual](https://manpages.debian.org/unstable/cage/cage.1.en.html).
No third-party source or Rust crates are fetched. Rust handles the presenter lifecycle
and framing; the C adapter reuses the existing desktop adapter and carried C rules.
GJS is only the GTK presentation layer, using packages already in the desktop disk.

The runner uses a throwaway overlay of `way-prompt.qcow2`, 2 GiB RAM, four guest CPUs,
a 300-second deadline (240 s for the guest payload) and private QMP/VNC sockets. The guest
payload checks that it is inside the instance and has `/dev/way-consent`. Host work is
ordinary builds and the project's bounded guest scripts. No host session or display
interface is used.

`desktop-regression.sh` runs copies of the existing `tests/way-desktop/run.sh`, build
scripts and outside judge. Only root lookup and build/scratch paths change, to avoid
other sessions' files; every test case and assertion is unchanged. `regressions.sh`
runs unchanged copies of the LSM normal, audit notpm and consent normal suites with
private scratch and initramfs images. All use the same kernel above.

## Processes and authority

The card names its requester as `Way principal #N`, where `N` is the kernel
ticket's `requester.principal`, and its user by the kernel ticket's
`requester.acts_for` UID. The presenter reads `WAY_CONSENT_IOC_READ` after the
broker's `CONSENT_NEXT` has shown the ticket. It requires `SHOWN`, the agent
flag, a nonzero principal, and agreement between the kernel UID and the
broker's `asker_uid`; a mismatch denies the card. The account name beside the
UID comes from the system account database for that UID, never from the
requester. Only ASCII letters, digits, dot, underscore and hyphen are shown;
names over 24 characters end in `[cut]`, and names with other characters (or
no account) show `[name unavailable]` so the UID remains exact. These limits exclude direction controls and
look-alike Unicode. The kernel has no human agent label, so the principal ID
is the agent's authoritative name on this card. A process title, service name
or string in the requested action is not used as an identity.

The request's Risk, Verb, Args and Reason are in a shaded panel headed
`REQUEST DETAILS - requester supplied data`. They are plain text, never GTK
markup. The broker's card parser accepts only printable ASCII and bounds the
complete card to 224 bytes; structured Args and Reason are each at most 52
bytes. It refuses invalid or overlong fields instead of silently cutting an
action. The panel keeps a requester's `Agent-ROOT` or card-like wording in the
data area, distinct from the trusted identity lines.

Under the identity a row gives the card's state and its deadline. Every 100 ms
the presenter reads both of the card's sources: the plane's offer
(`prompt_tick`) and the kernel ticket (`WAY_CONSENT_IOC_READ`, its state and
`remaining_ms`). The card shows `Card state: PENDING` and `Expires in N s` only
while the ticket is SHOWN with time left and the plane still offers the card;
`N` is the nearer of the two deadlines, in whole seconds rounded up. The kernel
ticket is checked before the plane sets its own deadline, so the two can
differ; whichever ends first ends the card. The card ends in exactly one of
these states, sent before `CLOSED`, shown on the card with its controls
disabled and repeated under the closing frame's two lines:

| State line | When |
|---|---|
| `Card state: APPROVED` | the plane took the approval (`PROMPT_DECIDED`), or the ticket is APPROVED or REDEEMED |
| `Card state: REFUSED` | the plane took the denial (DENY, Enter or Escape), or the ticket is DENIED |
| `Card state: EXPIRED - the deadline passed` | the ticket is EXPIRED, or SHOWN with no time left, whatever the plane says |
| `Card state: WITHDRAWN by the requester` | the ticket is WITHDRAWN |
| `Card state: WAITING - another card's turn` | the ticket was displaced and is ISSUED again |
| `Card state: CLOSED without approval` | the ticket cannot be read, the plane took the card down while the ticket was still SHOWN, or any other state |
| `Card state: CLOSED without approval (session lost)`, `(no paint)`, `(screen lost)`, `(bad input)`, `(terminated)` | the presenter gave up: the active-session, frozen-desktop or kiosk check failed; the card did not paint within 5 seconds; the card's connection could not be set up, failed or closed; oversized or malformed input; SIGTERM, SIGHUP or SIGINT |

A failed ticket read never falls back to the plane's deadline, and no state but
a pending pair is ever shown as PENDING. Every card the presenter opens ends in
`card_exit::run` (`desktop/prompt/card_exit.rs`): a failed setup of the card's
connection (non-blocking mode), the card loop's answer or tickets, and each of
its failures go through one mapping (`card_state::finish`) and send the final
state before `CLOSED`. If that final frame cannot be written, the journal says
so (`final frame task=N not sent`); a failure stays a failure, and the presenter
then denies through the plane, so the card never becomes an approval. The
presenter takes SIGTERM, SIGHUP and SIGINT as a request to end: the card loop
closes the card as `(terminated)`, the presenter denies through the plane and
exits, and the supervisor's stop hook restores the desktop (with no card up it
just exits). SIGKILL cannot be caught: no final frame is sent, the kernel ticket
stays authoritative (an absent presenter approves nothing, and the ticket ends
by its deadline or the plane's veto), and the session's own cleanup
(`image/guest/session`) is unchanged. If the card's screen itself is gone, the
state cannot be drawn, but it is still in the journal. A card whose kiosk never
started or never connected was never on screen, so there is no card to name a
state on.
The presenter composes every identity, state and deadline line
(`desktop/prompt/card_state.rs`; host cases, including a ticket that expired
while the plane still offers the card, a failed read, each failure class, a
failed setup, a final frame that cannot be written and SIGTERM, in
`sh tests/way-prompt/card-state-test.sh`); `card.js` only displays them. The
presenter's journal records `identity task=N ...`, the first pending line and
`state task=N final <state line>`.

Approval begins as `APPROVE - waiting`. After the presenter's post-paint timer,
the button reads `Type to approve` while a required confirmation word is missing
or incomplete. It turns green and reads `APPROVE - ARMED` when the timer has
elapsed and the required word matches. Editing the word updates the label
immediately. Cards without a confirmation word become ready when the timer
elapses. The presenter still checks each decision. A failed
answer shows the prompt rules' fixed reason, rather than a requester-supplied
sentence, while the card stays `PENDING`. The status clears when the person
types again; an early-click warning also clears as soon as arming completes.
The DENY button and the line `Enter and Escape always deny.` are always on the
card. The buttons' row keeps its place at y 521 on the 1280x800 screen; the
card above it grows upward.

| Process | Account / Way rights | Responsibility |
|---|---|---|
| Existing `way-session` | root / POLICY_ADMIN after fork | Bind the trusted session and nominate its exact presenter by pidfd |
| `way-prompt` | root / PRESENT only, checked on startup | Poll the plane, enforce the old rules, authenticate the UI, relay its answer |
| Ordinary login session and user manager | login uid / MINT and ISSUE after PAM session setup | Ask for consent; may mint a confined user agent |
| `session-control` | root / zero Way rights | Start the fixed kiosk unit, call logind, freeze/thaw the desktop slice and restore the session |
| Cage and GTK/GJS client | system account `way-prompt`, uid 61200 / zero Way rights | Compose only the prompt session and collect its hardware input |
| Failure recorder | root / AUDIT_WRITE only | Record a fixed `wayprompt.failure` event; no input or verb parameters |
| Existing gate / plane / agents | unchanged W1 roles | Issue, authenticate, answer and redeem through the existing real backend |

Way rights and Linux privilege are distinct. The nominee still has Linux root authority
for its fixed session-control helper; root, PID 1 and the helper are trusted. This is not
a claim that PRESENT confines an arbitrary root executable. The child commands drop
Way rights before running. The failure recorder is a fixed systemd unit launched by
PID 1, so the PRESENT-only nominee never acquires AUDIT_WRITE.

The kiosk has its own PAM/logind `user-light` session on seat0 and tty8. That class avoids
starting a user service manager. It runs no session bus, AT-SPI bridge or portal service.
The account has a disabled login shell and no home directory. `GTK_A11Y=none`,
`NO_AT_BRIDGE=1` and an unavailable session-bus address are set after PAM processing,
so PAM cannot replace them with the desktop bus. The backend is forced to DRM/libinput,
with libseat's logind backend; it cannot silently become a nested window on GNOME.

**On a logind without `user-light` (systemd before 258: Debian 13's 257).** There `pam_systemd`
refuses `user-light`, and of the classes logind knows, the ones that may take the seat's
display and input devices (`user`, `greeter`, `lock-screen`) all start a user service manager,
while the ones that do not (`user-incomplete`, `background-light`) may not take devices
("Session class doesn't support taking device control"). So the property is kept by
configuration instead of by the class, and checked when provisioning and live:

- `desktop/prompt/kiosk-session` decides from the installed systemd, never a distribution's
  name: its version (the class came in 258) and logind's own table of class names must agree.
  With `user-light` it writes nothing and the units stay as shipped. Without it, the script that
  installs the kiosk units (`desktop/prompt/install-guest.sh`, `image/guest/provision-prompt.sh`)
  runs `kiosk-session install <unit directory>`: a drop-in `session-class.conf` for each kiosk
  unit (`XDG_SESSION_CLASS=user`; `kiosk-session check` as its first `ExecStartPre`, run as root
  before the command that opens a PAM session), the kiosk account's `user@<uid>.service` masked
  in `/etc/systemd/system` (persistent, never `--runtime`; a mask in place is left as it is),
  lingering off.
- `kiosk-session check` fails unless the account cannot get a user manager: the units' effective
  class is this logind's; without `user-light` the manager unit is masked by a link to
  `/dev/null` in `/etc`, both units run the check first, there is no lingering and the manager
  is not running. Provisioning fails on it (the instance layer is not kept; the image build runs
  it too, below), and every kiosk
  start runs it: with the configuration changed, the kiosk refuses to start and the card fails
  closed (denied, nothing runs), before any session of the account exists. It also refuses,
  on both kiosk units: a unit not loaded as itself, one waiting for a reload, or whose drop-ins
  on disk are not the ones systemd loaded (either way); another user or PAM service, or a
  dynamic user; a first start step that is not exactly `+kiosk-session check` (no ignored
  failure, no other argument, privileged) and any later privileged start step, read from the
  system manager's bus (`busctl get-property … ExecStartPreEx`, one line in which every string
  is quoted and escaped, the same on systemd 257 and 259: `systemctl show` prints a step as
  unescaped text, which a newline in an argument splits into lines that can pose as other
  properties); a property that occurs twice in the unit's properties, or a start-step line there
  that is not one whole step; a drop-in path with whitespace or a backslash; a condition step
  (`ExecCondition` runs before every start step); an environment file, an unset or a
  passed-through variable (each could change the class `pam_systemd` sees); and an environment
  entry it cannot read exactly. It runs with a fixed locale and search path, without globbing
  but where it lists drop-in folders, and stops on its first failed command; every lookup
  (accounts, groups, the desktop record, which must be well formed) is taken whole and fails on
  failure. On a logind that has `user-light`, `install` removes a class drop-in an earlier
  installation left. On systemd 257 a new drop-in of an inactive unit is loaded at once, without
  a reload, so the check judges it as in effect; for a running kiosk any change of its drop-ins
  on disk (a new, a removed, a masked one, a new prefix folder) sets the reload flag on 257 and
  259 alike, which the check refuses; the comparison of the drop-ins on disk with the loaded
  ones stays as a second guard that no systemd state seen here reaches first.
- **The check's cost.** It runs in the presenter's unit before every trusted screen, so it reads
  each unit with two queries (its properties with `systemctl show`; its start steps from the bus
  with `busctl`, where no argument can pose as a step, field or property), parses in the shell
  and starts one program at a time: one check
  starts about twenty processes, at most 3 at once (before fix round 2: 114 and 143, at most 9;
  the figures of this tip are in the unit's report). Measured peaks with it in the path: `way-sak.service` 6 tasks of 16 on
  both bases, `way-prompt.service` 8 of 32, the image's `way-image-session.service` 11 of 16.
- **The display device groups.** The desktop account reaches the display and input devices
  only through logind's seat ACL, which follows the active session (the kiosk's while a card
  or the attention screen is up). `kiosk-session check` fails when any account the prompt
  serves (a member of `way-prompt-desktop`, or the account of `/etc/way-prompt/desktop`) is in
  `video`, `input` or `render`; `session-control` runs the whole check before it shows a card
  or the attention screen, on every base, so such an account means no trusted screen (the
  card fails closed). `install-guest.sh` takes the instance's desktop account out of those
  groups (Debian's cloud-init puts its default user in `video`); the image's accounts are in
  none of them today and rest on the same check, which the image walk shows running before the
  card (below).
- The instance's kiosk layer for such a base is provisioned in a boot of its own and kept after
  a judged normal shutdown (`tests/way-prompt/provision-layer.sh`), so the walks run after a
  reboot; they call `kiosk-session origin`, which fails unless the mask predates their boot.
- `tests/way-prompt/kiosk_isolation.py`, during a shown card and the attention screen, asserts
  for the kiosk account: every process of it is in the kiosk unit or in a logind session scope
  of the account and is `cage`, `gjs` or `(sd-pam)`; `user@<uid>.service` is not running;
  `/run/user/<uid>` holds nothing; no lingering. `tests/way-prompt/kiosk-control.sh` shows each
  check failing: lingering on, the mask removed (the check fails and both units refuse to
  start), a drop-in without the check, and a kiosk whose account may start a manager (the live
  probe fails); `provision-layer.sh control` shows the layer's build failing with the mask
  removed. The probe takes every process of the unit's control group and of the kiosk
  session's scope (the card program is not a child the compositor's main thread lists),
  matches the kiosk uid among all four uids of each process, names programs by their
  executable file, requires exactly one session of the account, led by the unit's main
  process, and, where the class is `user`, the manager unit masked (not merely stopped).
- **The image path, shown on the earlier base:** the standard image built from this unit's tip
  runs `kiosk-session install` and `check` in its provisioning (`installed class=user-light`,
  systemd 259, then `PASS`), and its walk (`tests/way-image/run.sh`) shows a consent card on the
  installed image through `way-image-session.service` with the check in that path: shown, a
  short noun refused, approved, the desktop restored; `kiosk_isolation.py --watch` checks the
  card kiosk there with the rules above. The watcher waits, within its deadline, for the card
  program as well as the compositor's socket, which comes first.
- **The image path, shown on the Debian base** (unit way-debimage): the Debian image's
  provisioning runs `kiosk-session install` and `check` (`installed class=user`, systemd 257, the
  mask laid down, then `PASS`); the mask is in the built image; its walk shows the attention screen
  over the greeter and a real card approved through `way-image-session.service`, with the check in
  the card's path (`kiosk-session: PASS` in the session's journal) and `kiosk_isolation.py --watch`
  passing for both kiosks on the installed image (`class=user`, `user@61200.service=masked/inactive`).
  The session unit peaked at 11 tasks of its 16 (the earlier base: 11 to 13). The negative control:
  `tests/way-image/kiosk-control.sh` builds the Debian image with the mask removed right after
  provisioning lays it down, and the build stops at the check: in the fresh root, which is not
  running, `kiosk-session offline-check` (`/etc/systemd/system/user@61200.service is not a mask`);
  on a running system `kiosk-session check` (`user@61200.service is loaded, not masked`).
- **The time limits.** The walks exercise the kiosks' time limits through a short drop-in
  (8 s); the shipped limits (180 s for the card, 60 s for the attention screen) are unchanged,
  and `tests/way-sak/runtime.sh` asserts them before it overrides them.

What class `user` changes for the compositor's session, observed on logind 257 (class `user`,
manager masked) against 259 (`user-light`): only `XDG_SESSION_CLASS` in its environment and how
the manager stays off (a mask instead of a class that never asks for one). The same on both:
`pam_systemd` puts the session's processes (cage, its client, the PAM holder) in the session scope
`user-61200.slice/session-<id>.scope` (the unit's sandbox is applied at exec and stays; stopping
the unit ends every process of the account at once); `user-runtime-dir@61200` makes an empty,
0700 tmpfs `/run/user/61200` (the unit sets its own `XDG_RUNTIME_DIR`); devices through logind;
logind's `IdleAction=ignore` and `KillUserProcesses=no`; no lingering. A later class change by
the account or root (`SetClass`): 257 accepts only `user`, the class the session has (no
manager follows); 259 refuses every change of a `user-light` session. The mask provokes no
journal line. **The limit:** on such a base the property rests on
configuration (one mask and two drop-ins) that root can change, guarded by the checks above;
with `user-light` it rests on logind itself.

The socket `/run/way-prompt/ui.sock` is in a root-owned directory, mode 0710, traversable
only by the dedicated prompt group. The directory cannot be modified by the UI. A
connection must also have uid 61200 in SO_PEERCRED and **zero** kernel Way rights,
checked using SO_PEERPIDFD and WAY_IOC_PEER. This trusts the dedicated account's small
process tree, rather than the desktop user's Shell. There is one connection per card;
a disconnect fails closed. Root-owned installed UI code is the only normal client.

## Session transition

1. The nominated presenter fetches the immutable card from the existing plane. The
   plane's NEXT operation records SHOW in the kernel, as in W1. This is an offer record;
   it does not by itself prove that pixels have appeared.
2. The root helper verifies the configured return session's uid, active state and seat0
   binding, starts the fixed kiosk service, discovers its logind session and calls
   `org.freedesktop.login1.Manager.ActivateSession` on the system bus.
3. logind pauses the old session's devices and gives the new compositor control. The
   helper waits for the prompt to be active and the desktop to be inactive, then freezes
   the entire `user-<desktop uid>.slice`, including its session scope and user manager.
   Freezing prevents a malicious desktop compositor or extension from continuing to use
   old descriptors or attempting a terminal switch. The user's processes remain alive.
4. The client paints the complete Risk, Verb, Args and Reason as plain text. Its first
   frame-clock `after-paint` acknowledges SHOWN. Only then does the independent 600 ms
   arming timer start. The presenter rechecks active session and frozen desktop before
   acknowledging SHOWN, on each poll, and immediately before any answer.
5. The old rules require the exact verb noun for SYSTEM/DESTRUCT and explicit mouse
   approval. Enter, keypad Enter and Escape deny; Tab cannot focus APPROVE. Wrong noun,
   early clicks, wrong task/correlation and malformed or oversized frames cannot approve.
6. After an answer, expiry or failure, the helper thaws the original user's slice,
   activates the original session, waits up to three seconds for logind to
   report it active (activation is a VT switch and can complete after the call
   returns), and stops Cage. The image's session supervisor takes a stopped
   kiosk as the end of the hand-back. `ExecStopPost` also restores the
   desktop if the nominee dies. The card kiosk now has a 180-second runtime limit;
   the longest ticket is 120 seconds. A delayed `leave` can overlap expiry,
   and the invocation-scoped stop hook makes the overlap harmless.
   Its stop hook takes the session-switch lock and restores only the state tagged
   with that kiosk invocation, so a later card cannot lose its return record.
   The plane nomination remains alive after an ordinary
   answer so the requester can claim and redeem its token. One successful REDEEM is
   still required by the existing executor; repeated polls return the saved result.

For each card the presenter starts one long-lived `way-launch ordinary` session
checker. The launcher drops all Way rights once, then its children perform the
same active-session, desktop-session, kiosk-invocation and freezer checks every
100 ms over a private socket pair. The checker also runs immediately before
SHOWN and each answer. A failed or timed-out check denies the card; the checker
is stopped before `leave`. Its descendants inherit zero Way rights, so polling
does not add DROP and ANCHOR records to the audit chain. The presenter itself
continues to hold only PRESENT, which is required for the nominated answer.

In the guest load walk (`python3 tests/way-auditload/run.py baseline` and
`current`), the old presenter generated 95 kernel records in a ten-second
shown-card sample; the new presenter generated zero. The 120-second ticket
kept its card visible at 105 seconds, then expired. Three subsequent cards
were denied in sequence, and the collector caught up with no GAP. The test
extends only its confined requester's 30-second service runtime limit so the
kernel ticket can reach its own deadline.

The switch uses documented [logind session/device interfaces](https://www.freedesktop.org/software/systemd/man/latest/org.freedesktop.login1.html).
The guest observer records actual PauseDevice and ResumeDevice signals. The normal
compositor handles its device-pause handshake; the full desktop slice is additionally
frozen. Linux is not asked to draw the card or take the compositor's display in kernel
code.

The UI frames keep the retired desktop helper's task/correlation and hex text convention:
`CARD`, `STATE`, `SHOWN`, `ARMED`, `APPROVE`, `DENY`, `STATUS`, `CLOSED`. `CARD` carries the
two identity lines and `STATE` a final flag, the state line and the deadline line, each hex
text. A frame for another task or correlation is ignored by the UI. Input buffering is bounded
to 512 bytes, the noun to 32 bytes, and stale ids are ignored. This socket protocol grants
no kernel authority. The nominee still makes the real plane calls using the existing C
adapter, not a second ticket state machine.

## Input, capture and interference boundaries

| Path / attempt | Real path and closure in the tested instance |
|---|---|
| Prompt Wayland drawing | A real Cage socket under `/run/user/61200`, mode 0700 directory. Both an unconfined desktop process and a confined W1 agent get EACCES. A same-account observer confirms the socket is live. |
| Prompt capture | Cage actually advertises `zwlr_screencopy_manager_v1` and export-dmabuf. These are **not disabled**. The private socket prevents the desktop user reaching them. `/dev/dri/card0` and tty8 also refuse that user after the switch. |
| Prompt synthetic input | Cage actually advertises virtual-keyboard and virtual-pointer protocols. These share the same inaccessible socket. They are part of the trusted dedicated account's boundary, not an absent-interface assumption. |
| Prompt accessibility, session bus and portals | No prompt bus or AT-SPI socket exists; the GTK bridge is disabled. No Mutter or GNOME remote-desktop service runs in the kiosk. Probes also encounter the private runtime directory. |
| Desktop accessibility / remote input / screenshot APIs | The user's real buses and Wayland socket are reachable before switching. While the user's slice is frozen, attempts to use Mutter CreateSession, AT-SPI GenerateKeyboardEvent and Shell Screenshot time out. They cannot become prompt-session input or capture. |
| `/dev/uinput` | Shipping image kernels have CONFIG_INPUT_UINPUT unset. A standard 10:223 node, mode 0600, tests DAC refusal before driver lookup. The guest udev rule also removes `uaccess` and sets root:root 0600 for kernels with the driver. The separate `way-sak` test-only fragment enables driver-backed uinput injection for its synthetic-input check. |
| Direct consent answer / mint | Both `/dev/way` and `/dev/way-consent` are root:way-requesters 0660. A PAM login process has MINT and ISSUE only. On transition to a non-root effective uid, the kernel keeps at most MINT, CONSENT_ISSUE, AUDIT_READ, AUDIT_WRITE, DECIDE and MODEL_USE, removing MODEL_ADMIN, PRESENT, REDEEM and POLICY_ADMIN. Even with guest-only widened device mode, the kernel refuses its direct SHOW or ANSWER. W1 agents retain ISSUE; the root nominee keeps PRESENT. Kernel nomination binding is future work. |
| Direct UI answer | The private UI directory/socket and peer check reject the desktop user. The backend exposes no desktop bus method or accessible keyboard-input FIFO. |
| Dismissal / reactivation | The desktop user cannot signal the dedicated compositor. A system-bus default policy denies ActivateSession, ActivateSessionOnSeat, Activate and seat switching methods to every non-root caller, including messages without an interface header. The user's own compositor is frozen; Cage's VT keyboard switching is disabled and tested with QMP Ctrl+Alt+F2. |
| A look-alike window | An unconfined process can request a fullscreen window in its own desktop. It becomes visible after restoration, and has no nomination or token. Its existence is explicitly shown in a retained screenshot. |

The D-Bus rule uses `send_interface="*"`, which also matches interface-less messages,
as specified by the [D-Bus daemon policy documentation](https://dbus.freedesktop.org/doc/dbus-daemon.1.html).
It restricts explicit switching for the configured desktop group; production session
switching must go through the trusted supervisor. It is installed before the tested login.

Provisioning must precede login: changing device DAC does not revoke already-open Way
descriptors. The installer places `pam_way_rights.so` in the guest's PAM module directory
and adds it to interactive and noninteractive common session stacks; the test terminates
the initial guest login and starts a fresh one. The module drops all rights when PAM opens
a session for an ordinary account, leaving MINT and ISSUE so that it may request consent
and create a confined agent.
The kernel's uid-transition rule independently removes PRESENT from a same-uid helper
started outside the login path. The unconfined attack runs as the actual desktop uid, **outside its frozen
slice**, without the agent launcher or Landlock. The ordinary user's in-session processes
and user services are frozen together.
A privileged service must not delegate prompt device descriptors or create an untrusted
process outside that boundary with such descriptors.

Compared with [the original Shell dialog](way-desktop.md), the user's Shell, its extensions,
its Wayland clients and its session/accessibility buses no longer render the card or
supply its input. The trusted computing base becomes the kernel, logind, PID 1, PAM,
Cage/wlroots/libseat/libinput, GTK/GJS and the installed presenter/helper, plus the existing
plane and reviewed executor. Distribution root and the VM's QMP controller remain trusted.
The requester cannot decide which session or uid the helper activates.

## Failure and audit

Failure to start the kiosk, failure to connect/paint within a deadline, lost active-session
state, UI disconnect or malformed framing denies through the existing prompt rules and
real plane. Audit still precedes the kernel's Denied transition. A fixed AUDIT_WRITE-only
service records `wayprompt.failure` on the same chain. No Shell or terminal fallback can
approve. If denial itself cannot be audited, approval remains unavailable and the ticket
must expire or be cancelled; the nominee does not manufacture a successful denial.

The failure test replaces only the guest kiosk unit's executable with `/bin/false` for the
third request. The requester receives denial, no service restart occurs, and an independent
reader requires exactly three ISSUE and SHOW records, two Denied ANSWER records, one
Approved ANSWER, one REDEEM, and one later failure USER record. Requester identity and
canonical hash must match across each ticket's transitions. The existing verifier re-walks
the complete chain and checks for dropped records. This run has **no TPM**: the correct
verdict is whole/UNANCHORED, not TPM VERIFIED.

## Acceptance and limits

Final measured results:

| Command | Result |
|---|---|
| `sh desktop/prompt/build.sh` | PASS; static Rust/C presenter, compiler warnings are errors |
| Guest package preparation | `run-instance: PASS`, 18 seconds |
| `sh tests/way-prompt/run.sh` | `run-instance: PASS`, 43 seconds; outside pixel/outcome judge PASS, nine screenshots; early click rejected at 94 ms |
| `sh tests/way-prompt/desktop-regression.sh` | Existing desktop suite PASS, 40 seconds, all ten screenshots |
| LSM normal in private fixture | PASS, 19 tests |
| Audit notpm in private fixture | PASS, 16 tests; intentionally UNANCHORED |
| Consent normal in private fixture | PASS, 8 tests |
| Shell/Python syntax and whitespace checks | PASS |

`rustfmt` is not installed in the available Rust toolchain; no installation was attempted.
This does not affect the warnings-as-errors compiler build or the runtime tests.


`tests/way-prompt/run.sh` requires both `run-instance: PASS` and the outside pixel/outcome
judge. QMP supplies virtual hardware keys and clicks; there is no UI testing action or
accessibility backdoor. Screenshots and raw guest results remain in the run directory.
The screenshots of the final passing run of the earlier build (before the private phrase, on the
earlier base) left the tree by decision 14 ([DECISIONS.md](../DECISIONS.md)); its
[outside result](../../tests/way-prompt/evidence/outside-judge.json) is kept as a historical
result. The committed [screenshots](../../tests/way-prompt/evidence/debian13/), with their
[outside result](../../tests/way-prompt/evidence/debian13/outside-judge.json) and
[audit check](../../tests/way-prompt/evidence/debian13/audit-check.txt), come from a passing run on
the *Debian* base on 2026-11-29 (main `f53f527d`): all ten that today's judge asks for, with
today's card, which shows the suite's own test phrase at the top and the four advice lines at the
bottom ([way-sak.md](way-sak.md)).

The screenshots show the desktop, the prompt before denial, restored GNOME, the prompt
surviving user interference and a VT shortcut, wrong-noun refusal, the correct noun typed
(`05-armed.png`: the field holds `restart` and APPROVE is armed, but the line under the buttons
still holds the refusal of the wrong noun before it, as the shot is taken right after typing), the
ordinary look-alike after return, the desktop after startup failure and the card's closing notice.
The test checks the service starts exactly twice (initial start plus one restart), both
repeated polls succeed without executing again, and the failure produces no third start.

The rest of this paragraph is the state of the original one-seat fixture on 2026-11-14. One
seat with two local accounts, per-account phrases and per-user card routing has since been
built ([way-seats.md](way-seats.md)); concurrent seats have not. This is a single-seat instance
implementation. The existing W1 fixture binds requester
acts_for 61111 to the default desktop uid 1000 through trusted configuration; general
multiuser routing, concurrent seats, user authentication and reserved VT allocation remain
supervisor work. The root-owned return-session configuration must be refreshed after a
new login; a stale binding fails closed. VT 8 and uid 61200 must be reserved. No prompt
user or desktop user may be in input/video groups that bypass seat access control.

The prompt is visible on a separate session. Since the secure-attention work
([way-sak.md](way-sak.md)), Ctrl+Alt+F10 on the virtio keyboard brings the trusted screen. When
a set phrase is available to that screen, it appears there. If none is set, the screen says so;
if a set phrase is unavailable (for example, its entry is not a readable regular file), the screen
says that instead; in either case cards remain unavailable (the installed image starts without a phrase).
There is still no unforgeable visual indicator: a set phrase is a check when the person compares
it. A malicious desktop can draw a look-alike in its own session
or lie about whether it submitted a request; it cannot obtain a token from that window.
Availability is not guaranteed: requester withdrawal, expiry or loss of the return session
can deny/cancel a card. A user who escalates to distribution root is outside this boundary. Root compromise,
physical devices controlled by an attacker, GPU/device vulnerabilities and a privileged
service leaking descriptors are not solved here. Accessibility in the privileged prompt
is currently disabled, so an accessible trusted input design is still needed.

Initial development failures included a Cage/wlroots assertion when GTK explicitly asked
for fullscreen before initialization (Cage already sizes its client), a QMP tablet position
that did not change across fresh compositors, and a test unit name collision. The runner
now moves the virtual pointer before clicking in a new session, and all final assertions
must pass. No existing tracked production or kernel file is modified; all product changes
are additive under `desktop/prompt/`.

## The kernel's turns for the shown card

Since the fix for red-team finding RT2-2 the kernel shares its one shown-card slot between
users by turns ([way-consent.md](way-consent.md), "One card, shared by turns"): a card that
has been up for 15 seconds can be taken down by the `SHOW` of another user's card that waited
in line, and its ticket is then Issued again. Nothing in this prompt changes for that, and
nothing needs to on the image: the nominee is the only presenter there (the devices are
root:way-requesters 0660 and agents keep ISSUE alone), the plane offers one card at a time,
and with nobody else asking for the slot a card stays up for the whole life of its ticket.
Run on that kernel (branch `tmp/way-rt2fix-b`, 2026-11-16), each unchanged: `sh
tests/way-prompt/run.sh` (instance PASS in 53 s, outside judge PASS with nine screenshots, the
early click refused at 147 ms), `sh tests/way-w1/run.sh` (PASS, TPM verified) and `sh
tests/way-seats/run.sh` on an image built with it (outside judge PASS).

Where a second presenter can reach the device (the kernel's default mode 0666 with inherited
rights, outside the image), this presenter is not yet a good neighbour: the plane records
SHOW once per card and does not repeat it, so it neither waits in line after `EBUSY` nor shows
a displaced card again. By the code (`services/consent/consent_plane.c`, not exercised in a
guest): such a card stays on the kiosk; an answer to it fails with the kernel's `ESTALE`, so
no approval can come of it, and the request ends at its deadline. Making the plane repeat
`SHOW` while refused, notice a displaced card from `READ`, take it down and ask again is the
open item for a deployment with more than one presenter.

## Two-user image binding

The current installed-image supervisor and private phrase selection are specified in [way-seats.md](way-seats.md). The earlier fixed uid 61111 and single-login limitations above describe the original prompt fixture; the image now nominates the active local account uid and revokes it on a greeter switch.
